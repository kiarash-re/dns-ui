package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// Admin is a panel login.
type Admin struct {
	ID              int64   `json:"id"`
	Username        string  `json:"username"`
	PassHash        string  `json:"-"`
	TOTPSecret      string  `json:"-"`
	Theme           string  `json:"-"`
	Role            string  `json:"role"`
	Enabled         bool    `json:"enabled"`
	MaxClients      int     `json:"max_clients"`
	MaxTrafficGB    float64 `json:"max_traffic_gb"`
	AllowedGroupIDs []int64 `json:"allowed_group_ids"`
	Created         int64   `json:"created"`
}

// IsSuperadmin reports whether this admin has full superadmin privileges.
func (a *Admin) IsSuperadmin() bool {
	return a != nil && (a.Role == "" || a.Role == "superadmin")
}

// Token is an API token (the secret itself is shown once and stored hashed).
type Token struct {
	ID       int64  `json:"id"`
	AdminID  *int64 `json:"admin_id,omitempty"`
	Name     string `json:"name"`
	Last4    string `json:"last4"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
	Expires  int64  `json:"expires"`
}

// Hash is the SHA-256 hex of a secret (sessions and tokens are long random values).
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// RandomString returns n random bytes as URL-safe base64 without padding.
func RandomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// RandomAlnum returns a random string of letters and digits.
func RandomAlnum(n int) string {
	const set = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

func (d *DB) AdminCount() int {
	ctx, cancel := d.queryCtx()
	defer cancel()

	var n int
	_ = d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n)
	return n
}

const adminCols = `id,username,pass_hash,totp_secret,theme,role,enabled,max_clients,max_traffic_gb,allowed_group_ids,created`

func scanAdmin(row interface{ Scan(...any) error }) (*Admin, error) {
	var a Admin
	var allowed []byte
	var created time.Time
	err := row.Scan(
		&a.ID, &a.Username, &a.PassHash, &a.TOTPSecret, &a.Theme,
		&a.Role, &a.Enabled, &a.MaxClients, &a.MaxTrafficGB, &allowed, &created,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if a.Role == "" {
		a.Role = "superadmin"
	}
	unmarshalJSON(allowed, &a.AllowedGroupIDs)
	if a.AllowedGroupIDs == nil {
		a.AllowedGroupIDs = []int64{}
	}
	a.Created = created.Unix()
	return &a, nil
}

func (d *DB) Admins() ([]*Admin, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+adminCols+` FROM admins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Admin{}
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) AdminByName(name string) (*Admin, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	return scanAdmin(d.Pool.QueryRow(ctx, `SELECT `+adminCols+` FROM admins WHERE username = $1`, name))
}

func (d *DB) Admin(id int64) (*Admin, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	return scanAdmin(d.Pool.QueryRow(ctx, `SELECT `+adminCols+` FROM admins WHERE id = $1`, id))
}

// FirstAdmin returns the oldest admin (the single-admin panel uses it from the CLI).
func (d *DB) FirstAdmin() (*Admin, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	return scanAdmin(d.Pool.QueryRow(ctx, `SELECT `+adminCols+` FROM admins ORDER BY id LIMIT 1`))
}

func (d *DB) EnabledSuperadminCount() (int, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	var n int
	err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM admins WHERE enabled = TRUE AND (role = '' OR role = 'superadmin')`).Scan(&n)
	return n, err
}

func (d *DB) CreateAdmin(a *Admin) error {
	if a.Role == "" {
		a.Role = "reseller"
	}
	if a.AllowedGroupIDs == nil {
		a.AllowedGroupIDs = []int64{}
	}
	a.Created = now()
	ctx, cancel := d.queryCtx()
	defer cancel()

	err := d.Pool.QueryRow(ctx, `INSERT INTO admins(
		username,pass_hash,totp_secret,theme,role,enabled,max_clients,max_traffic_gb,allowed_group_ids,created
	) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) RETURNING id`,
		a.Username, a.PassHash, a.TOTPSecret, a.Theme, a.Role, a.Enabled,
		a.MaxClients, a.MaxTrafficGB, marshalJSON(a.AllowedGroupIDs), unixToTime(a.Created),
	).Scan(&a.ID)
	return uniq(err, "this username is taken")
}

func (d *DB) DeleteAdmin(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM admins WHERE id = $1`, id)
	return err
}

func (d *DB) DeleteAdminSessions(adminID int64) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, _ = d.Pool.Exec(ctx, `DELETE FROM sessions WHERE admin_id = $1`, adminID)
}

// SetAdmin creates the first admin or changes its username and password.
func (d *DB) SetAdmin(username, password string) error {
	if err := PasswordOK(password); err != nil {
		return err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	a, err := d.FirstAdmin()
	if errors.Is(err, ErrNotFound) {
		ctx, cancel := d.queryCtx()
		defer cancel()
		_, err = d.Pool.Exec(ctx, `INSERT INTO admins(username,pass_hash,created) VALUES($1,$2,$3)`, username, string(h), time.Now().UTC())
		return uniq(err, "this username is taken")
	}
	if err != nil {
		return err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()
	_, err = d.Pool.Exec(ctx, `UPDATE admins SET username = $1, pass_hash = $2 WHERE id = $3`, username, string(h), a.ID)
	if err == nil {
		_, _ = d.Pool.Exec(ctx, `DELETE FROM sessions WHERE admin_id = $1`, a.ID)
	}
	return uniq(err, "this username is taken")
}

func (d *DB) UpdateAdmin(a *Admin) error {
	if a.Role == "" {
		a.Role = "superadmin"
	}
	if a.AllowedGroupIDs == nil {
		a.AllowedGroupIDs = []int64{}
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE admins SET
		username = $1, pass_hash = $2, totp_secret = $3, theme = $4,
		role = $5, enabled = $6, max_clients = $7, max_traffic_gb = $8, allowed_group_ids = $9::jsonb
		WHERE id = $10`,
		a.Username, a.PassHash, a.TOTPSecret, a.Theme,
		a.Role, a.Enabled, a.MaxClients, a.MaxTrafficGB, marshalJSON(a.AllowedGroupIDs), a.ID)
	return uniq(err, "this username is taken")
}

// CheckPassword compares a password with the stored hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// PasswordOK checks a new password's length: 8 characters or more, and at most 72 bytes,
// all that bcrypt uses.
func PasswordOK(p string) error {
	if utf8.RuneCountInString(p) < 8 {
		return errors.New("use at least 8 characters for the password")
	}
	if len(p) > 72 {
		return errors.New("the password is too long (72 bytes at most)")
	}
	return nil
}

// HashPassword returns a bcrypt hash.
func HashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
	return string(h), err
}

// ---- sessions ----

// NewSession stores a session and returns its secret.
func (d *DB) NewSession(adminID int64, ip string, ttl int64) (string, error) {
	tok := RandomString(32)
	created := time.Now().UTC()
	expiresAt := created.Add(time.Duration(ttl) * time.Second)

	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `INSERT INTO sessions(token_hash,admin_id,created,expires_at,ip) VALUES($1,$2,$3,$4,$5)`,
		Hash(tok), adminID, created, expiresAt, ip)
	_, _ = d.Pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, created)
	return tok, err
}

// Session returns the admin of a live session.
func (d *DB) Session(tok string) (int64, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	var id int64
	var exp time.Time
	err := d.Pool.QueryRow(ctx, `SELECT admin_id, expires_at FROM sessions WHERE token_hash = $1`, Hash(tok)).Scan(&id, &exp)
	if err != nil || exp.Before(time.Now().UTC()) {
		return 0, ErrNotFound
	}
	return id, nil
}

// DeleteOtherSessions signs an admin out everywhere but the session keep ("" for all).
func (d *DB) DeleteOtherSessions(adminID int64, keep string) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, _ = d.Pool.Exec(ctx, `DELETE FROM sessions WHERE admin_id = $1 AND token_hash <> $2`, adminID, Hash(keep))
}

func (d *DB) DeleteSession(tok string) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, _ = d.Pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, Hash(tok))
}

// ---- API tokens ----

const TokenPrefix = "dns-ui_"

func scanToken(sc interface{ Scan(...any) error }) (*Token, error) {
	var t Token
	var created time.Time
	var lastUsed, expiresAt *time.Time
	if err := sc.Scan(&t.ID, &t.AdminID, &t.Name, &t.Last4, &created, &lastUsed, &expiresAt); err != nil {
		return nil, err
	}
	t.Created = created.Unix()
	t.LastUsed = nullTimeToUnix(lastUsed)
	t.Expires = nullTimeToUnix(expiresAt)
	return &t, nil
}

func (d *DB) Tokens() ([]*Token, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT id,admin_id,name,last4,created,last_used,expires_at FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) TokensForAdmin(adminID int64) ([]*Token, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT id,admin_id,name,last4,created,last_used,expires_at FROM api_tokens WHERE admin_id = $1 ORDER BY id`, adminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) TokenByID(id int64) (*Token, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	t, err := scanToken(d.Pool.QueryRow(ctx, `SELECT id,admin_id,name,last4,created,last_used,expires_at FROM api_tokens WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// NewToken creates a superadmin/legacy token and returns it with its secret (shown once).
func (d *DB) NewToken(name string, expires int64) (*Token, string, error) {
	return d.NewTokenForAdmin(nil, name, expires)
}

// NewTokenForAdmin creates an API token scoped to adminID (nil for legacy superadmin token).
func (d *DB) NewTokenForAdmin(adminID *int64, name string, expires int64) (*Token, string, error) {
	secret := TokenPrefix + RandomAlnum(32)
	t := &Token{AdminID: adminID, Name: name, Last4: secret[len(secret)-4:], Created: now(), Expires: expires}

	ctx, cancel := d.queryCtx()
	defer cancel()

	err := d.Pool.QueryRow(ctx, `INSERT INTO api_tokens(admin_id,name,token_hash,last4,created,expires_at)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
		t.AdminID, t.Name, Hash(secret), t.Last4, unixToTime(t.Created), unixToNullTime(t.Expires),
	).Scan(&t.ID)
	if err != nil {
		return nil, "", err
	}
	return t, secret, nil
}

// ResolveToken validates a bearer token, records its use asynchronously, and returns its owning Admin.
func (d *DB) ResolveToken(secret string) (*Admin, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return nil, ErrNotFound
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	var id int64
	var adminID *int64
	var exp *time.Time
	if err := d.Pool.QueryRow(ctx, `SELECT id, admin_id, expires_at FROM api_tokens WHERE token_hash = $1`, Hash(secret)).Scan(&id, &adminID, &exp); err != nil {
		return nil, ErrNotFound
	}
	if exp != nil && exp.Before(time.Now().UTC()) {
		return nil, ErrNotFound
	}
	var a *Admin
	var err error
	if adminID != nil {
		a, err = d.Admin(*adminID)
	} else {
		a, err = d.FirstAdmin()
	}
	if err != nil || !a.Enabled {
		return nil, ErrNotFound
	}
	d.recordTokenUse(id)
	return a, nil
}

// CheckToken validates a bearer token and records its use asynchronously.
func (d *DB) CheckToken(secret string) bool {
	_, err := d.ResolveToken(secret)
	return err == nil
}

func (d *DB) recordTokenUse(id int64) {
	d.tokMu.Lock()
	d.tokUsed[id] = time.Now().UTC()
	d.tokMu.Unlock()
}

func (d *DB) tokenFlushLoop() {
	defer close(d.tokDone)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			d.flushTokenUses(ctx)
			cancel()
		case <-d.tokStop:
			return
		}
	}
}

func (d *DB) flushTokenUses(ctx context.Context) {
	d.tokMu.Lock()
	if len(d.tokUsed) == 0 {
		d.tokMu.Unlock()
		return
	}
	pending := d.tokUsed
	d.tokUsed = make(map[int64]time.Time)
	d.tokMu.Unlock()

	ids := make([]int64, 0, len(pending))
	times := make([]time.Time, 0, len(pending))
	for id, ts := range pending {
		ids = append(ids, id)
		times = append(times, ts)
	}

	if _, err := d.Pool.Exec(ctx, `UPDATE api_tokens AS t
		SET last_used = GREATEST(COALESCE(t.last_used, u.ts), u.ts)
		FROM UNNEST($1::bigint[], $2::timestamptz[]) AS u(id, ts)
		WHERE t.id = u.id`, ids, times); err != nil {
		d.log.Debug("flush token last_used failed", "err", err)
	}
}

func (d *DB) DeleteToken(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM api_tokens WHERE id = $1`, id)
	return err
}

// ---- audit and system log ----

// AuditEntry is one panel event.
type AuditEntry struct {
	ID      int64  `json:"id"`
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"` // login, change, backup, node, system
	Event   string `json:"event"`
	Details string `json:"details"`
	IP      string `json:"ip"`
	CC      string `json:"cc"`
	Result  string `json:"result"`
}

func (d *DB) Audit(e AuditEntry) {
	if e.TS == 0 {
		e.TS = now()
	}
	if e.Result == "" {
		e.Result = "ok"
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, _ = d.Pool.Exec(ctx, `INSERT INTO audit(ts,kind,event,details,ip,cc,result) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		time.Unix(e.TS, 0).UTC(), e.Kind, e.Event, e.Details, e.IP, e.CC, e.Result)
}

// SysEntry is one system log line.
type SysEntry struct {
	ID    int64  `json:"id"`
	TS    int64  `json:"ts"` // unix ms
	Level string `json:"level"`
	Comp  string `json:"comp"`
	Msg   string `json:"msg"`
}
