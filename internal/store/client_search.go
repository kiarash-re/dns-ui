package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrClientSearch = errors.New("invalid client search")

type ClientSearch struct {
	Query, Status, Sort string
	Page, Limit         int
	OwnerID             *int64
}

func (d *DB) SearchClients(ctx context.Context, in ClientSearch) ([]*Client, int, error) {
	order := "id"
	switch in.Sort {
	case "":
	case "name":
		order = "lower(name), id"
	case "name_desc":
		order = "lower(name) DESC, id DESC"
	case "usage":
		order = "used_bytes DESC, id"
	case "usage_asc":
		order = "used_bytes, id DESC"
	case "newest":
		order = "created DESC, id"
	case "oldest":
		order = "created, id DESC"
	default:
		return nil, 0, fmt.Errorf("%w: unknown sort", ErrClientSearch)
	}

	var conditions []string
	var args []any
	bind := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	if in.OwnerID != nil {
		conditions = append(conditions, "owner_id = "+bind(*in.OwnerID))
	}
	if in.Query != "" {
		escaped := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(in.Query)
		q := bind("%" + strings.ToLower(escaped) + "%")
		conditions = append(conditions, "(lower(name) LIKE "+q+" OR lower(ips::text) LIKE "+q+")")
	}
	today := time.Now().UTC().Format(time.DateOnly)
	switch in.Status {
	case "", "all":
	case "disabled":
		conditions = append(conditions, "(NOT enabled OR status = 'disabled')")
	case "on_hold":
		conditions = append(conditions, "enabled", "status = 'on_hold'")
	case "expired":
		conditions = append(conditions, "enabled", "status <> 'on_hold'", "expires <> ''", "left(expires,10) < "+bind(today))
	case "limited":
		conditions = append(conditions, "enabled", "status <> 'on_hold'", "(expires = '' OR left(expires,10) >= "+bind(today)+")", "limit_gb > 0", "used_bytes >= limit_gb * 1e9")
	case "active", "throttled":
		conditions = append(conditions, "enabled", "status <> 'on_hold'", "(expires = '' OR left(expires,10) >= "+bind(today)+")")
		if in.Status == "throttled" {
			conditions = append(conditions, "speed_mbps > 0", "limit_gb > 0", "used_bytes >= limit_gb * 1e9")
		} else {
			conditions = append(conditions, "(limit_gb <= 0 OR used_bytes < limit_gb * 1e9)")
		}
	default:
		return nil, 0, fmt.Errorf("%w: unknown status", ErrClientSearch)
	}
	from := " FROM clients"
	if len(conditions) != 0 {
		from += " WHERE " + strings.Join(conditions, " AND ")
	}
	query := "SELECT " + clientCols + from + " ORDER BY " + order
	if in.Limit == 0 {
		clients, err := queryClients(ctx, d.Pool, query, args...)
		return clients, len(clients), err
	}
	if in.Page < 1 || in.Page > 1_000_000_000 || in.Limit < 1 || in.Limit > 200 {
		return nil, 0, fmt.Errorf("%w: invalid page or limit", ErrClientSearch)
	}
	tx, err := d.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx)
	var count int
	if err := tx.QueryRow(ctx, "SELECT count(*)"+from, args...).Scan(&count); err != nil {
		return nil, 0, err
	}
	query += " LIMIT " + bind(in.Limit) + " OFFSET " + bind(int64(in.Page-1)*int64(in.Limit))
	clients, err := queryClients(ctx, tx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	return clients, count, tx.Commit(ctx)
}

func queryClients(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, query string, args ...any) ([]*Client, error) {
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		clients = append(clients, c)
	}
	return clients, rows.Err()
}

func (d *DB) ClientsByID(ctx context.Context, ids []int64) ([]*Client, error) {
	return queryClients(ctx, d.Pool, "SELECT "+clientCols+" FROM clients WHERE id = ANY($1) ORDER BY id", ids)
}
