package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrAddressConflict = errors.New("this IP range conflicts with an existing client")
var ErrOwnerQuota = errors.New("reseller client or traffic quota exceeded")

// Keep the JSON representation for old agents and archives. The exclusion
// constraint is the authoritative check, including concurrent direct imports.
// Broader prefixes subsume narrower ones within the same client's assignment.
var clientIntegrity = []string{
	`CREATE TABLE client_networks (
 client_id BIGINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
 network CIDR NOT NULL,
 CONSTRAINT client_network_overlap EXCLUDE USING gist (network inet_ops WITH &&)
 )`,
	`CREATE INDEX client_network_by_client ON client_networks(client_id)`,
	`CREATE FUNCTION sync_client_networks() RETURNS trigger LANGUAGE plpgsql AS $$
 DECLARE prefix cidr;
 BEGIN
 IF TG_OP='UPDATE' THEN
 DELETE FROM client_networks WHERE client_id=NEW.id;
 END IF;
 FOR prefix IN SELECT n FROM (SELECT DISTINCT network(btrim(ip)::inet) AS n
 FROM jsonb_array_elements_text(NEW.ips) AS a(ip) WHERE btrim(ip)<>'') s
 ORDER BY family(n), masklen(n), n
 LOOP
 IF NOT EXISTS (SELECT 1 FROM client_networks WHERE client_id=NEW.id AND network >>= prefix) THEN
 INSERT INTO client_networks VALUES (NEW.id,prefix);
 END IF;
 END LOOP;
 RETURN NEW;
 END $$`,
	`CREATE TRIGGER claim_client_networks AFTER INSERT OR UPDATE OF ips ON clients
 FOR EACH ROW EXECUTE FUNCTION sync_client_networks()`,
	`UPDATE clients SET ips=ips WHERE ips <> '[]'::jsonb`,
	`CREATE TABLE usage_receipts (batch_id TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
}

// NormalizeIPOrPrefix normalizes an IP address or CIDR prefix, unmapping IPv4-mapped IPv6
// addresses and masking CIDR host bits so Go validation and PostgreSQL client_networks agree.
func NormalizeIPOrPrefix(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), true
	}
	return s, false
}

func normalizeClientIPs(ips []string) ([]string, error) {
	if len(ips) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(ips))
	seen := make(map[string]bool, len(ips))
	for _, raw := range ips {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, ok := NormalizeIPOrPrefix(raw)
		if !ok {
			return nil, fmt.Errorf("invalid IP or CIDR: %s", raw)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func sameSingleIP(raw string, ip netip.Addr) bool {
	s := strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap() == ip
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.IsSingleIP() && p.Addr().Unmap() == ip
	}
	return false
}

func prefixCoversIP(raw string, ip netip.Addr) bool {
	s := strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap() == ip
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked().Contains(ip)
	}
	return false
}

func clientWriteError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.ConstraintName == "client_network_overlap" {
		return ErrAddressConflict
	}
	return err
}

// Lock only the affected resellers, in stable order. Read the final allocation
// in a new READ COMMITTED statement after waiting for any concurrent writer.
func checkClientQuotas(ctx context.Context, tx pgx.Tx, clients []*Client) error {
	ids := make([]int64, 0)
	seen := map[int64]bool{}
	for _, c := range clients {
		if c.OwnerID != nil && !seen[*c.OwnerID] {
			ids = append(ids, *c.OwnerID)
			seen[*c.OwnerID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM admins WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE`, ids); err != nil {
		return err
	}
	var over bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT a.id FROM admins a JOIN clients c ON c.owner_id=a.id
 WHERE a.id=ANY($1) AND a.role='reseller'
 GROUP BY a.id
 HAVING (a.max_clients>0 AND count(*)>a.max_clients)
 OR (a.max_traffic_gb>0 AND (coalesce(bool_or(c.limit_gb<=0 OR (c.next_plan IS NOT NULL AND coalesce((c.next_plan->>'limit_gb')::float8,0)<=0)), false)
 OR sum(greatest(c.limit_gb,coalesce((c.next_plan->>'limit_gb')::float8,0)))>a.max_traffic_gb+1e-9)))`, ids).Scan(&over)
	if err != nil {
		return err
	}
	if over {
		return ErrOwnerQuota
	}
	return nil
}
