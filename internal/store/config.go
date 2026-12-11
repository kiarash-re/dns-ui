package store

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Config holds PostgreSQL / TimescaleDB connection pool and runtime settings.
type Config struct {
	URL                 string
	MaxConns            int32
	MinConns            int32
	MaxConnLifetime     time.Duration
	MaxConnIdleTime     time.Duration
	HealthCheckPeriod   time.Duration
	ConnectTimeout      time.Duration
	QueryTimeout        time.Duration
	MaxWriteConcurrency int
	PgBouncer           bool
	ExecMode            string
	DisableTimescale    bool
	RetentionDays       int
}

// DefaultConfig returns a Config with production defaults for the given database URL.
func DefaultConfig(rawURL string) Config {
	return Config{
		URL:                 rawURL,
		MaxConns:            25,
		MinConns:            4,
		MaxConnLifetime:     30 * time.Minute,
		MaxConnIdleTime:     5 * time.Minute,
		HealthCheckPeriod:   30 * time.Second,
		ConnectTimeout:      10 * time.Second,
		QueryTimeout:        30 * time.Second,
		MaxWriteConcurrency: 4,
		PgBouncer:           isPgBouncerURL(rawURL),
		ExecMode:            "",
		DisableTimescale:    false,
		RetentionDays:       31,
	}
}

// withDefaults fills any zero-valued fields in c with DefaultConfig values.
func (c Config) withDefaults() Config {
	def := DefaultConfig(c.URL)
	if c.MaxConns <= 0 {
		c.MaxConns = def.MaxConns
	}
	if c.MinConns <= 0 {
		c.MinConns = def.MinConns
	}
	if c.MinConns > c.MaxConns {
		c.MinConns = c.MaxConns
	}
	if c.MaxConnLifetime <= 0 {
		c.MaxConnLifetime = def.MaxConnLifetime
	}
	if c.MaxConnIdleTime <= 0 {
		c.MaxConnIdleTime = def.MaxConnIdleTime
	}
	if c.HealthCheckPeriod <= 0 {
		c.HealthCheckPeriod = def.HealthCheckPeriod
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = def.ConnectTimeout
	}
	if c.QueryTimeout <= 0 {
		c.QueryTimeout = def.QueryTimeout
	}
	if c.MaxWriteConcurrency <= 0 {
		c.MaxWriteConcurrency = def.MaxWriteConcurrency
	}
	if c.RetentionDays <= 0 {
		c.RetentionDays = def.RetentionDays
	}
	return c
}

// ConfigFromEnv builds a Config from environment variables, optionally falling back
// to <dataDir>/database.env for values not set in the process environment.
func ConfigFromEnv(dataDir string) (Config, error) {
	fileEnv := map[string]string{}
	if dataDir != "" {
		if m, err := parseEnvFile(filepath.Join(dataDir, "database.env")); err == nil {
			fileEnv = m
		} else if !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("read database.env: %w", err)
		}
	}

	get := func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
		if v, ok := fileEnv[key]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
		return "", false
	}

	rawURL, ok := get("DNS_UI_DATABASE_URL")
	if !ok {
		rawURL, ok = get("DATABASE_URL")
	}
	if !ok || rawURL == "" {
		return Config{}, errors.New("database URL is not configured (set DNS_UI_DATABASE_URL or DATABASE_URL)")
	}

	cfg := DefaultConfig(rawURL)

	if v, ok := get("DNS_UI_DB_MAX_CONNS"); ok {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_MAX_CONNS %q", v)
		}
		cfg.MaxConns = int32(n)
	}
	if v, ok := get("DNS_UI_DB_MIN_CONNS"); ok {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_MIN_CONNS %q", v)
		}
		cfg.MinConns = int32(n)
	}
	if v, ok := get("DNS_UI_DB_MAX_CONN_LIFETIME"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_MAX_CONN_LIFETIME %q", v)
		}
		cfg.MaxConnLifetime = d
	}
	if v, ok := get("DNS_UI_DB_MAX_CONN_IDLE_TIME"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_MAX_CONN_IDLE_TIME %q", v)
		}
		cfg.MaxConnIdleTime = d
	}
	if v, ok := get("DNS_UI_DB_HEALTH_CHECK_PERIOD"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_HEALTH_CHECK_PERIOD %q", v)
		}
		cfg.HealthCheckPeriod = d
	}
	if v, ok := get("DNS_UI_DB_CONNECT_TIMEOUT"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_CONNECT_TIMEOUT %q", v)
		}
		cfg.ConnectTimeout = d
	}
	if v, ok := get("DNS_UI_DB_QUERY_TIMEOUT"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_QUERY_TIMEOUT %q", v)
		}
		cfg.QueryTimeout = d
	}
	if v, ok := get("DNS_UI_DB_MAX_WRITE_CONCURRENCY"); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_MAX_WRITE_CONCURRENCY %q", v)
		}
		cfg.MaxWriteConcurrency = n
	}
	if v, ok := get("DNS_UI_DB_PGBOUNCER"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_PGBOUNCER %q", v)
		}
		cfg.PgBouncer = b
	}
	if v, ok := get("DNS_UI_DB_EXEC_MODE"); ok {
		mode := strings.ToLower(v)
		switch mode {
		case "", "exec", "simple", "cache_statement", "cache_describe":
			cfg.ExecMode = mode
		default:
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_EXEC_MODE %q (expected exec, simple, cache_statement, or cache_describe)", v)
		}
	}
	if v, ok := get("DNS_UI_DB_DISABLE_TIMESCALE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid DNS_UI_DB_DISABLE_TIMESCALE %q", v)
		}
		cfg.DisableTimescale = b
	}
	if v, ok := get("DNS_UI_RETENTION_DAYS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return Config{}, fmt.Errorf("invalid DNS_UI_RETENTION_DAYS %q", v)
		}
		cfg.RetentionDays = n
	}

	return cfg.withDefaults(), nil
}

// QueryExecMode resolves the pgx query execution mode from ExecMode and PgBouncer.
func (c Config) QueryExecMode() pgx.QueryExecMode {
	switch strings.ToLower(strings.TrimSpace(c.ExecMode)) {
	case "simple":
		return pgx.QueryExecModeSimpleProtocol
	case "exec":
		return pgx.QueryExecModeExec
	case "cache_describe":
		return pgx.QueryExecModeCacheDescribe
	case "cache_statement":
		return pgx.QueryExecModeCacheStatement
	default:
		if c.PgBouncer {
			return pgx.QueryExecModeExec
		}
		return pgx.QueryExecModeCacheStatement
	}
}

func isPgBouncerURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return u.Port() == "6432"
}

func parseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if len(v) >= 2 {
			if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
				v = v[1 : len(v)-1]
			}
		}
		out[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
