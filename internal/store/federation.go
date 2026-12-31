package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type FederationShard struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	BaseURL           string     `json:"base_url"`
	APIToken          string     `json:"-"`
	HasToken          bool       `json:"has_token"`
	Region            string     `json:"region"`
	Enabled           bool       `json:"enabled"`
	MaxClients        int        `json:"max_clients"`
	Weight            int        `json:"weight"`
	LastStatus        string     `json:"last_status"`
	LastError         string     `json:"last_error"`
	LastLatencyMS     float64    `json:"last_latency_ms"`
	LastClients       int        `json:"last_clients"`
	LastActiveClients int        `json:"last_active_clients"`
	LastVersion       string     `json:"last_version"`
	LastCheckedAt     *time.Time `json:"last_checked_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// The panel supplies its installation secret, which is outside PostgreSQL.
// Separate this use from relay authentication and bind each token to its URL.
func federationAEAD(secret []byte) (cipher.AEAD, error) {
	if len(secret) == 0 {
		return nil, errors.New("missing federation encryption key")
	}
	key, err := hkdf.Key(sha256.New, secret, nil, "dns-ui/federation/api-token/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealFederationToken(secret []byte, baseURL, token string) (string, error) {
	if strings.TrimSpace(token) == "" {
		return "", errors.New("missing shard API token")
	}
	a, err := federationAEAD(secret)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(a.Seal(nil, nil, []byte(token), []byte(baseURL))), nil
}

func openFederationToken(secret []byte, baseURL, encoded string) (string, error) {
	a, err := federationAEAD(secret)
	if err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	raw, err := a.Open(nil, nil, data, []byte(baseURL))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

const federationShardCols = `id,name,base_url,api_token_enc<>'',region,enabled,max_clients,weight,last_status,last_error,
 last_latency_ms,last_clients,last_active_clients,last_version,last_checked_at,created_at,updated_at`

func scanFederationShard(row pgx.Row, s *FederationShard, extra ...any) error {
	cols := []any{&s.ID, &s.Name, &s.BaseURL, &s.HasToken, &s.Region, &s.Enabled, &s.MaxClients, &s.Weight, &s.LastStatus, &s.LastError,
		&s.LastLatencyMS, &s.LastClients, &s.LastActiveClients, &s.LastVersion, &s.LastCheckedAt, &s.CreatedAt, &s.UpdatedAt}
	return federationRowError(row.Scan(append(cols, extra...)...))
}

func federationRowError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// ListFederationShards reads metadata only. Decrypt a credential only for the target peer.
func (d *DB) ListFederationShards(ctx context.Context) ([]FederationShard, error) {
	rows, err := d.Pool.Query(ctx, "SELECT "+federationShardCols+" FROM federation_shards ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FederationShard{}
	for rows.Next() {
		var s FederationShard
		if err := scanFederationShard(rows, &s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) GetFederationShard(ctx context.Context, id int64, secret []byte) (*FederationShard, error) {
	var s FederationShard
	var enc string
	if err := scanFederationShard(d.Pool.QueryRow(ctx, "SELECT "+federationShardCols+",api_token_enc FROM federation_shards WHERE id=$1", id), &s, &enc); err != nil {
		return nil, err
	}
	token, err := openFederationToken(secret, s.BaseURL, enc)
	if err != nil {
		return nil, err
	}
	s.APIToken = token
	return &s, nil
}

func (d *DB) CreateFederationShard(ctx context.Context, s *FederationShard, secret []byte) error {
	enc, err := sealFederationToken(secret, s.BaseURL, s.APIToken)
	if err != nil {
		return err
	}
	return scanFederationShard(d.Pool.QueryRow(ctx, `INSERT INTO federation_shards(name,base_url,api_token_enc,region,enabled,max_clients,weight)
 VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING `+federationShardCols, s.Name, s.BaseURL, enc, s.Region, s.Enabled, s.MaxClients, s.Weight), s)
}

var ErrFederationTokenRequired = errors.New("changing base_url requires a new api_token")

func (d *DB) UpdateFederationShard(ctx context.Context, s *FederationShard, secret []byte) error {
	s.BaseURL = strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	token := strings.TrimSpace(s.APIToken)
	// Guard read/modify/write against concurrent credential rotation.
	if token == "" {
		old, err := d.GetFederationShard(ctx, s.ID, secret)
		if err != nil {
			return err
		}
		if s.BaseURL != strings.TrimRight(strings.TrimSpace(old.BaseURL), "/") {
			return ErrFederationTokenRequired
		}
		token = old.APIToken
		if s.UpdatedAt.IsZero() {
			s.UpdatedAt = old.UpdatedAt
		}
	}
	enc, err := sealFederationToken(secret, s.BaseURL, token)
	if err != nil {
		return err
	}
	return scanFederationShard(d.Pool.QueryRow(ctx, `UPDATE federation_shards SET name=$1,base_url=$2,api_token_enc=$3,
 region=$4,enabled=$5,max_clients=$6,weight=$7,updated_at=now(),last_status='unknown',last_checked_at=NULL,last_error=''
 WHERE id=$8 AND updated_at=$9 RETURNING `+federationShardCols, s.Name, s.BaseURL, enc, s.Region, s.Enabled, s.MaxClients, s.Weight, s.ID, s.UpdatedAt), s)
}

func (d *DB) UpdateFederationShardHealth(ctx context.Context, s *FederationShard) error {
	checkedAt := time.Now()
	if s.LastCheckedAt != nil {
		checkedAt = *s.LastCheckedAt
	}
	return federationRowError(d.Pool.QueryRow(ctx, `UPDATE federation_shards SET last_status=$1,last_error=$2,last_latency_ms=$3,
 last_clients=$4,last_active_clients=$5,last_version=$6,last_checked_at=$9 WHERE id=$7 AND updated_at=$8
 AND (last_checked_at IS NULL OR last_checked_at <= $9) RETURNING last_checked_at`,
		s.LastStatus, s.LastError, s.LastLatencyMS, s.LastClients, s.LastActiveClients, s.LastVersion, s.ID, s.UpdatedAt, checkedAt).Scan(&s.LastCheckedAt))
}

func (d *DB) DeleteFederationShard(ctx context.Context, id int64) error {
	return federationRowError(d.Pool.QueryRow(ctx, "DELETE FROM federation_shards WHERE id=$1 RETURNING id", id).Scan(&id))
}

type FederationClient struct {
	ID             int64     `json:"id"`
	ExternalID     string    `json:"external_id"`
	ShardID        int64     `json:"shard_id"`
	RemoteClientID int64     `json:"remote_client_id"`
	Username       string    `json:"username"`
	PlanName       string    `json:"plan_name"`
	Status         string    `json:"status"`
	IdempotencyKey string    `json:"-"`
	RequestHash    string    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

const federationClientCols = `id,external_id,shard_id,remote_client_id,username,plan_name,status,idempotency_key,request_hash,created_at,updated_at`

func scanFederationClient(row pgx.Row) (*FederationClient, error) {
	var c FederationClient
	err := row.Scan(&c.ID, &c.ExternalID, &c.ShardID, &c.RemoteClientID, &c.Username, &c.PlanName, &c.Status, &c.IdempotencyKey, &c.RequestHash, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, federationRowError(err)
	}
	return &c, nil
}

var ErrFederationFull = errors.New("shard has no available capacity")

// ReserveFederationClient serializes the last-slot check and pending insert
// on one shard. The transaction ends before contacting the peer. An uncertain
// remote outcome leaves a durable assignment for a retry of the same order.
func (d *DB) ReserveFederationClient(ctx context.Context, c *FederationClient, revision time.Time) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var free, pending int
		err := tx.QueryRow(ctx, `SELECT max_clients-last_clients FROM federation_shards
 WHERE id=$1 AND updated_at=$2 AND enabled AND last_status='ok' FOR UPDATE`, c.ShardID, revision).Scan(&free)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFederationFull
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM federation_clients WHERE shard_id=$1 AND remote_client_id=0", c.ShardID).Scan(&pending); err != nil {
			return err
		}
		if free <= pending {
			return ErrFederationFull
		}
		return tx.QueryRow(ctx, `INSERT INTO federation_clients
 (external_id,shard_id,username,plan_name,status,idempotency_key,request_hash)
 VALUES ($1,$2,$3,$4,'pending',$5,$6) RETURNING id,created_at,updated_at`, c.ExternalID, c.ShardID, c.Username, c.PlanName, c.IdempotencyKey, c.RequestHash).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt)
	})
}

// An update cannot transfer another order's binding to a different peer.
func (d *DB) UpsertFederationClient(ctx context.Context, c *FederationClient) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		// Take the reservation lock first. After waiting for any other activation,
		// use a fresh statement snapshot to count only the first pending -> active change.
		if c.Status == "active" && c.RemoteClientID > 0 {
			if _, err := tx.Exec(ctx, "SELECT id FROM federation_shards WHERE id=$1 FOR UPDATE", c.ShardID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE federation_shards SET last_clients=last_clients+1,
 last_active_clients=last_active_clients+1,last_checked_at=GREATEST(last_checked_at,clock_timestamp())
 WHERE id=$1 AND EXISTS (SELECT 1 FROM federation_clients WHERE shard_id=$1 AND external_id=$2
 AND remote_client_id=0 AND status='pending')`, c.ShardID, c.ExternalID); err != nil {
				return err
			}
		}
		return federationRowError(tx.QueryRow(ctx, `INSERT INTO federation_clients AS f
 (external_id,shard_id,remote_client_id,username,plan_name,status,idempotency_key,request_hash)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (external_id) DO UPDATE SET
 remote_client_id=excluded.remote_client_id,username=excluded.username,plan_name=excluded.plan_name,status=excluded.status,updated_at=now()
 WHERE f.shard_id=excluded.shard_id AND f.idempotency_key=excluded.idempotency_key AND f.request_hash=excluded.request_hash
 AND excluded.remote_client_id>0 AND f.remote_client_id IN (0,excluded.remote_client_id)
 RETURNING id,created_at,updated_at`, c.ExternalID, c.ShardID, c.RemoteClientID, c.Username, c.PlanName, c.Status, c.IdempotencyKey, c.RequestHash).Scan(&c.ID, &c.CreatedAt, &c.UpdatedAt))
	})
}

func (d *DB) GetFederationClientByExternalID(ctx context.Context, id string) (*FederationClient, error) {
	return scanFederationClient(d.Pool.QueryRow(ctx, "SELECT "+federationClientCols+" FROM federation_clients WHERE external_id=$1", id))
}

func (d *DB) GetFederationClientByIdempotencyKey(ctx context.Context, key string) (*FederationClient, error) {
	return scanFederationClient(d.Pool.QueryRow(ctx, "SELECT "+federationClientCols+" FROM federation_clients WHERE idempotency_key=$1 AND idempotency_key<>''", key))
}

func (d *DB) UpdateFederationClientStatus(ctx context.Context, id int64, status string) error {
	return federationRowError(d.Pool.QueryRow(ctx, "UPDATE federation_clients SET status=$2,updated_at=now() WHERE id=$1 RETURNING id", id, status).Scan(&id))
}

func (d *DB) DeleteFederationClient(ctx context.Context, id int64) error {
	return federationRowError(d.Pool.QueryRow(ctx, "DELETE FROM federation_clients WHERE id=$1 RETURNING id", id).Scan(&id))
}

type FederationClientSearch struct {
	Query, Status string
	ShardID       int64
	Page, Limit   int
}

func (d *DB) SearchFederationClients(ctx context.Context, in FederationClientSearch) ([]FederationClient, int, error) {
	if in.Page < 1 || in.Page > 1_000_000_000 || in.Limit < 1 || in.Limit > 200 || in.ShardID < 0 {
		return nil, 0, ErrClientSearch
	}
	tx, err := d.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx)
	const from = ` FROM federation_clients WHERE ($1::bigint=0 OR shard_id=$1) AND ($2::text='' OR status=$2)
 AND ($3::text='' OR external_id ILIKE $3 OR username ILIKE $3 OR plan_name ILIKE $3)`
	q := strings.TrimSpace(in.Query)
	if q != "" {
		q = "%" + escapeLike(q) + "%"
	}
	var total int
	if err := tx.QueryRow(ctx, "SELECT count(*)"+from, in.ShardID, in.Status, q).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, "SELECT "+federationClientCols+from+" ORDER BY id LIMIT $4 OFFSET $5", in.ShardID, in.Status, q, in.Limit, int64(in.Page-1)*int64(in.Limit))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []FederationClient{}
	for rows.Next() {
		c, err := scanFederationClient(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, tx.Commit(ctx)
}
