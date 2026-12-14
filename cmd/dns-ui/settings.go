package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

// settingsStore abstracts the persistence operations needed by `dns-ui setting`
// so validation, error propagation, and write ordering can be unit-tested without PostgreSQL.
type settingsStore interface {
	ReadGeneralRevision() (config.General, string, error)
	PutGeneralVersioned(gen config.General, expected string) (string, error)
	ReadSSL() (config.SSL, error)
	PutSSL(ssl config.SSL) error
	FirstAdmin() (*store.Admin, error)
	SetAdmin(username, password string) error
	UpdateAdmin(a *store.Admin) error
}

type transactionalSettingsStore interface {
	applySettingsPlan(plan settingsPlan) error
}

type settingsPlan struct {
	setAdmin    bool
	adminUser   string
	adminPass   string
	saveGeneral bool
	gen         config.General
	genRev      string
	saveSSL     bool
	ssl         config.SSL
	reset2fa    bool
	admin       *store.Admin
}

type dbSettingsStore struct {
	db *store.DB
}

func (s *dbSettingsStore) ReadGeneralRevision() (config.General, string, error) {
	return config.ReadGeneralRevision(s.db)
}

func (s *dbSettingsStore) PutGeneralVersioned(gen config.General, expected string) (string, error) {
	return s.db.PutVersionedJSON(config.KeyGeneral, gen, expected)
}

func (s *dbSettingsStore) ReadSSL() (config.SSL, error) {
	return config.ReadSSL(s.db)
}

func (s *dbSettingsStore) PutSSL(ssl config.SSL) error {
	return s.db.PutJSON(config.KeySSL, ssl)
}

func (s *dbSettingsStore) FirstAdmin() (*store.Admin, error) {
	return s.db.FirstAdmin()
}

func (s *dbSettingsStore) SetAdmin(username, password string) error {
	return s.db.SetAdmin(username, password)
}

func (s *dbSettingsStore) UpdateAdmin(a *store.Admin) error {
	return s.db.UpdateAdmin(a)
}

// applySettingsPlan commits all planned CLI setting mutations inside a single
// PostgreSQL transaction so a failure at any step rolls back earlier writes.
func (s *dbSettingsStore) applySettingsPlan(plan settingsPlan) error {
	if !plan.setAdmin && !plan.saveGeneral && !plan.saveSSL && !plan.reset2fa {
		return nil
	}

	var passHash string
	if plan.setAdmin {
		h, err := bcrypt.GenerateFromPassword([]byte(plan.adminPass), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		passHash = string(h)
	}

	var genJSON []byte
	if plan.saveGeneral {
		var err error
		genJSON, err = json.Marshal(plan.gen)
		if err != nil {
			return err
		}
	}

	var sslJSON []byte
	if plan.saveSSL {
		var err error
		sslJSON, err = json.Marshal(plan.ssl)
		if err != nil {
			return err
		}
	}

	timeout := s.db.Config.QueryTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return store.RetryTx(ctx, s.db.Pool, 3, func(tx pgx.Tx) error {
		if plan.setAdmin {
			var adminID int64
			err := tx.QueryRow(ctx, `SELECT id FROM admins ORDER BY id LIMIT 1`).Scan(&adminID)
			if errors.Is(err, pgx.ErrNoRows) {
				if _, err := tx.Exec(ctx, `INSERT INTO admins(username,pass_hash,created) VALUES($1,$2,$3)`, plan.adminUser, passHash, time.Now().UTC()); err != nil {
					return uniqueUsernameErr(err)
				}
			} else if err != nil {
				return err
			} else {
				if _, err := tx.Exec(ctx, `UPDATE admins SET username = $1, pass_hash = $2 WHERE id = $3`, plan.adminUser, passHash, adminID); err != nil {
					return uniqueUsernameErr(err)
				}
				if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE admin_id = $1`, adminID); err != nil {
					return err
				}
			}
		}

		if plan.saveGeneral {
			var rev string
			var err error
			if plan.genRev == "0" {
				err = tx.QueryRow(ctx, `INSERT INTO settings (key,value) VALUES ($1,$2::jsonb) ON CONFLICT DO NOTHING RETURNING xmin::text`, config.KeyGeneral, string(genJSON)).Scan(&rev)
			} else {
				err = tx.QueryRow(ctx, `UPDATE settings SET value=$2::jsonb WHERE key=$1 AND xmin::text=$3 RETURNING xmin::text`, config.KeyGeneral, string(genJSON), plan.genRev).Scan(&rev)
			}
			if errors.Is(err, pgx.ErrNoRows) {
				return store.ErrSettingConflict
			}
			if err != nil {
				return err
			}
		}

		if plan.saveSSL {
			if _, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, config.KeySSL, string(sslJSON)); err != nil {
				return err
			}
		}

		if plan.reset2fa {
			tag, err := tx.Exec(ctx, `UPDATE admins SET totp_secret = '' WHERE id = (SELECT id FROM admins ORDER BY id LIMIT 1)`)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return store.ErrNotFound
			}
		}

		return nil
	})
}

func uniqueUsernameErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return errors.New("this username is taken")
	}
	return err
}

// prepareSettingsPlan reads current state and validates every requested change
// before any write is executed.
func prepareSettingsPlan(st settingsStore, in settingsIn) (settingsPlan, error) {
	gen, rev, err := st.ReadGeneralRevision()
	if err != nil {
		return settingsPlan{}, err
	}
	plan := settingsPlan{
		gen:    gen,
		genRev: rev,
	}

	var firstAdmin *store.Admin
	var adminLoaded bool
	var adminErr error
	loadFirstAdmin := func() (*store.Admin, error) {
		if !adminLoaded {
			firstAdmin, adminErr = st.FirstAdmin()
			adminLoaded = true
		}
		return firstAdmin, adminErr
	}

	// 1. Validate admin credential changes.
	if in.user != "" || in.pass != "" {
		a, err := loadFirstAdmin()
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return settingsPlan{}, err
		}
		u, pw := strings.TrimSpace(in.user), in.pass
		if err == nil {
			if u == "" {
				u = a.Username
			}
			if pw == "" {
				return settingsPlan{}, errors.New("give --password too")
			}
		} else if u == "" || pw == "" {
			return settingsPlan{}, errors.New("give --username and --password")
		}
		if strings.ContainsAny(u, " \t") {
			return settingsPlan{}, errors.New("the username cannot be empty or have spaces")
		}
		if err := store.PasswordOK(pw); err != nil {
			return settingsPlan{}, err
		}
		plan.setAdmin = true
		plan.adminUser = u
		plan.adminPass = pw
	}

	// 2. Validate general panel address settings (port, path, domain).
	if in.portSet || in.port != 0 {
		if in.port < 1 || in.port > 65535 {
			return settingsPlan{}, errors.New("the port must be between 1 and 65535")
		}
		plan.gen.Port = in.port
		plan.saveGeneral = true
	}
	if in.path != "" {
		p := in.path
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		if !config.ValidPath(p) {
			return settingsPlan{}, errors.New("the path may only have letters, digits and . _ ~ - /")
		}
		plan.gen.Path = p
		plan.saveGeneral = true
	}
	if in.domain != "" {
		d := strings.ToLower(strings.TrimSpace(in.domain))
		if !config.ValidHost(d) {
			return settingsPlan{}, errors.New("the address must be a domain like panel.example.com or an IP address")
		}
		plan.gen.Domain = d
		plan.saveGeneral = true
	}

	// 3. Validate SSL settings against the resulting general configuration.
	if in.ssl != "" || in.email != "" {
		ssl, err := st.ReadSSL()
		if err != nil {
			return settingsPlan{}, err
		}
		switch in.ssl {
		case "":
		case "none", "http":
			ssl.Method = in.ssl
		default:
			return settingsPlan{}, errors.New("--ssl is none or http")
		}
		if in.email != "" {
			ssl.Email = strings.TrimSpace(in.email)
		}
		if ssl.Method == "http" && plan.gen.Domain == "" {
			return settingsPlan{}, errors.New("Let's Encrypt needs the panel address: give --domain too")
		}
		plan.ssl = ssl
		plan.saveSSL = true
	}

	// 4. Validate 2FA reset target exists (or will be created by this request).
	if in.reset2fa {
		a, err := loadFirstAdmin()
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) || !plan.setAdmin {
				return settingsPlan{}, err
			}
		} else {
			cp := *a
			cp.TOTPSecret = ""
			plan.admin = &cp
		}
		plan.reset2fa = true
	}

	return plan, nil
}

func applySettingsDB(db *store.DB, in settingsIn) error {
	return applySettingsWithStore(&dbSettingsStore{db: db}, in, os.Stdout)
}

func applySettingsWithStore(st settingsStore, in settingsIn, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	plan, err := prepareSettingsPlan(st, in)
	if err != nil {
		return err
	}

	if txStore, ok := st.(transactionalSettingsStore); ok {
		if err := txStore.applySettingsPlan(plan); err != nil {
			return err
		}
	} else {
		if plan.setAdmin {
			if err := st.SetAdmin(plan.adminUser, plan.adminPass); err != nil {
				return err
			}
		}
		if plan.saveGeneral {
			if _, err := st.PutGeneralVersioned(plan.gen, plan.genRev); err != nil {
				return err
			}
		}
		if plan.saveSSL {
			if err := st.PutSSL(plan.ssl); err != nil {
				return err
			}
		}
		if plan.reset2fa {
			a := plan.admin
			if a == nil || plan.setAdmin {
				loaded, err := st.FirstAdmin()
				if err != nil {
					return err
				}
				cp := *loaded
				a = &cp
			}
			a.TOTPSecret = ""
			if err := st.UpdateAdmin(a); err != nil {
				return err
			}
		}
	}

	if plan.setAdmin && !in.first {
		fmt.Fprintln(out, "Sign-in changed.")
	}
	if plan.saveGeneral {
		switch {
		case in.first:
		case version.Docker():
			fmt.Fprintln(out, "Panel address changed. Restart the container to apply: docker restart dns-ui")
		default:
			fmt.Fprintln(out, "Panel address changed. Restart to apply: systemctl restart dns-ui")
		}
	}
	if plan.saveSSL && !in.first {
		fmt.Fprintln(out, "SSL changed.")
	}
	if plan.reset2fa {
		fmt.Fprintln(out, "Two-factor sign-in is off.")
	}
	if in.show {
		a, err := st.FirstAdmin()
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		ssl, err := st.ReadSSL()
		if err != nil {
			return err
		}
		name := ""
		if a != nil {
			name = a.Username
		}
		fmt.Fprintf(out, "Username: %s\nPort: %d\nPath: %s\nDomain: %s\nSSL: %s\n", name, plan.gen.Port, plan.gen.Path, plan.gen.Domain, ssl.Method)
	}
	return nil
}
