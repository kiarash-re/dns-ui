package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// KeyBackupSchedule is the settings table key for scheduled encrypted off-site backups.
const KeyBackupSchedule = "backup_schedule"

const (
	BackupCadenceDaily  = "daily"
	BackupCadenceWeekly = "weekly"

	BackupRetentionMin     = 1
	BackupRetentionMax     = 90
	BackupRetentionDefault = 7
)

// BackupS3Config configures an S3-compatible off-site backup destination.
type BackupS3Config struct {
	Enabled   bool   `json:"enabled"`
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	PathStyle bool   `json:"path_style"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

// BackupS3Public is the redacted S3 configuration returned by GET APIs.
type BackupS3Public struct {
	Enabled      bool   `json:"enabled"`
	Endpoint     string `json:"endpoint"`
	Region       string `json:"region"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix"`
	PathStyle    bool   `json:"path_style"`
	HasAccessKey bool   `json:"has_access_key"`
	HasSecretKey bool   `json:"has_secret_key"`
}

// BackupTelegramConfig configures off-site encrypted backup delivery via Telegram.
type BackupTelegramConfig struct {
	Enabled bool   `json:"enabled"`
	ChatID  string `json:"chat_id"`
}

// BackupSchedule holds scheduled off-site encrypted backup settings and last-run status.
// Stored in the settings table; plaintext secrets must never be returned by GET APIs.
type BackupSchedule struct {
	Enabled         bool                 `json:"enabled"`
	Cadence         string               `json:"cadence"`
	Retention       int                  `json:"retention"`
	Passphrase      string               `json:"passphrase"`
	S3              BackupS3Config       `json:"s3"`
	Telegram        BackupTelegramConfig `json:"telegram"`
	LastRunAt       int64                `json:"last_run_at"`
	LastStatus      string               `json:"last_status"`
	LastError       string               `json:"last_error"`
	LastSizeBytes   int64                `json:"last_size_bytes"`
	LastArchiveName string               `json:"last_archive_name"`
}

// BackupSchedulePublic is the secret-redacted representation returned by GET APIs.
type BackupSchedulePublic struct {
	Enabled         bool                 `json:"enabled"`
	Cadence         string               `json:"cadence"`
	Retention       int                  `json:"retention"`
	HasPassphrase   bool                 `json:"has_passphrase"`
	S3              BackupS3Public       `json:"s3"`
	Telegram        BackupTelegramConfig `json:"telegram"`
	LastRunAt       int64                `json:"last_run_at"`
	LastStatus      string               `json:"last_status"`
	LastError       string               `json:"last_error"`
	LastSizeBytes   int64                `json:"last_size_bytes"`
	LastArchiveName string               `json:"last_archive_name"`
}

// DefaultBackupSchedule returns safe defaults for off-site backup scheduling.
func DefaultBackupSchedule() BackupSchedule {
	return BackupSchedule{
		Cadence:   BackupCadenceDaily,
		Retention: BackupRetentionDefault,
	}
}

// Public returns a secret-free view suitable for API responses.
func (s BackupSchedule) Public() BackupSchedulePublic {
	return BackupSchedulePublic{
		Enabled:       s.Enabled,
		Cadence:       s.Cadence,
		Retention:     s.Retention,
		HasPassphrase: s.Passphrase != "",
		S3: BackupS3Public{
			Enabled:      s.S3.Enabled,
			Endpoint:     s.S3.Endpoint,
			Region:       s.S3.Region,
			Bucket:       s.S3.Bucket,
			Prefix:       s.S3.Prefix,
			PathStyle:    s.S3.PathStyle,
			HasAccessKey: s.S3.AccessKey != "",
			HasSecretKey: s.S3.SecretKey != "",
		},
		Telegram:        s.Telegram,
		LastRunAt:       s.LastRunAt,
		LastStatus:      s.LastStatus,
		LastError:       s.LastError,
		LastSizeBytes:   s.LastSizeBytes,
		LastArchiveName: s.LastArchiveName,
	}
}

// ReadBackupSchedule reads the backup schedule from the database.
func ReadBackupSchedule(db *store.DB) (BackupSchedule, error) {
	v := DefaultBackupSchedule()
	if _, err := db.GetVersionedJSON(KeyBackupSchedule, &v); err != nil {
		return BackupSchedule{}, err
	}
	return v, nil
}

// LoadBackupSchedule loads the backup schedule for display, falling back to defaults on error.
func LoadBackupSchedule(db *store.DB) BackupSchedule {
	v, err := ReadBackupSchedule(db)
	if err != nil {
		return DefaultBackupSchedule()
	}
	return v
}

var (
	s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Validate validates the backup schedule with strict production SSRF enforcement.
func (s BackupSchedule) Validate() error {
	return s.ValidateWithOptions(false)
}

// ValidateWithOptions validates the backup schedule. allowLoopback is a test-only seam
// permitting loopback httptest.NewServer endpoints while still blocking cloud metadata IPs.
func (s BackupSchedule) ValidateWithOptions(allowLoopback bool) error {
	if s.Cadence != BackupCadenceDaily && s.Cadence != BackupCadenceWeekly {
		return fmt.Errorf("backup cadence must be %q or %q", BackupCadenceDaily, BackupCadenceWeekly)
	}
	if s.Retention < BackupRetentionMin || s.Retention > BackupRetentionMax {
		return fmt.Errorf("backup retention must be between %d and %d", BackupRetentionMin, BackupRetentionMax)
	}
	if s.Enabled {
		if strings.TrimSpace(s.Passphrase) == "" {
			return errors.New("encryption passphrase is required when off-site backups are enabled")
		}
		if !s.S3.Enabled && !s.Telegram.Enabled {
			return errors.New("enable at least one off-site backup destination (S3 or Telegram)")
		}
	}
	if s.S3.Enabled {
		if _, err := ValidateS3Endpoint(s.S3.Endpoint, allowLoopback); err != nil {
			return err
		}
		if err := ValidateS3Bucket(s.S3.Bucket); err != nil {
			return err
		}
		if err := ValidateS3Prefix(s.S3.Prefix); err != nil {
			return err
		}
		if strings.TrimSpace(s.S3.Region) != "" && !s3RegionRe.MatchString(strings.TrimSpace(s.S3.Region)) {
			return errors.New("invalid S3 region")
		}
		if strings.TrimSpace(s.S3.AccessKey) == "" || strings.TrimSpace(s.S3.SecretKey) == "" {
			return errors.New("S3 access key and secret key are required when S3 is enabled")
		}
		if hasHeaderControlChars(s.S3.AccessKey) || hasHeaderControlChars(s.S3.SecretKey) {
			return errors.New("S3 credentials must not contain control characters")
		}
	} else {
		if strings.TrimSpace(s.S3.Endpoint) != "" {
			if _, err := ValidateS3Endpoint(s.S3.Endpoint, allowLoopback); err != nil {
				return err
			}
		}
		if strings.TrimSpace(s.S3.Bucket) != "" {
			if err := ValidateS3Bucket(s.S3.Bucket); err != nil {
				return err
			}
		}
		if strings.TrimSpace(s.S3.Prefix) != "" {
			if err := ValidateS3Prefix(s.S3.Prefix); err != nil {
				return err
			}
		}
		if strings.TrimSpace(s.S3.Region) != "" && !s3RegionRe.MatchString(strings.TrimSpace(s.S3.Region)) {
			return errors.New("invalid S3 region")
		}
	}
	if hasHeaderControlChars(s.Telegram.ChatID) {
		return errors.New("invalid Telegram chat ID")
	}
	return nil
}

// ValidateS3Endpoint enforces https:// scheme (http:// is allowed only for loopback
// endpoints when allowLoopback is true) and SSRF protections on an S3 endpoint URL.
// Cloud metadata addresses (169.254.169.254, fd00:ec2::254, metadata.google.internal, etc.)
// are always rejected, even when allowLoopback is true for local httptest servers.
func ValidateS3Endpoint(raw string, allowLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("S3 endpoint URL is required")
	}
	u, err := probe.ValidateWebhookURL(trimmed, allowLoopback)
	if err != nil {
		return nil, fmt.Errorf("invalid S3 endpoint: %w", err)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("invalid S3 endpoint: query parameters and fragments are not allowed")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "metadata.goog" || host == "metadata.google.internal" || strings.HasSuffix(host, ".metadata.google.internal") {
		return nil, errors.New("invalid S3 endpoint: cloud metadata host is not allowed")
	}
	isLoopbackHost := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !probe.PublicIP(ip) && !(allowLoopback && ip.IsLoopback()) {
			return nil, errors.New("invalid S3 endpoint: non-public IP address is not allowed")
		}
		isLoopbackHost = ip.IsLoopback()
	}
	if u.Scheme != "https" && !(allowLoopback && isLoopbackHost) {
		return nil, errors.New("invalid S3 endpoint: https:// is required")
	}
	return u, nil
}

// ValidateS3Bucket validates an S3 bucket name against safe DNS-compatible bucket rules.
func ValidateS3Bucket(bucket string) error {
	b := strings.TrimSpace(bucket)
	if b == "" {
		return errors.New("S3 bucket name is required")
	}
	if strings.Contains(b, "..") || !s3BucketRe.MatchString(b) {
		return errors.New("invalid S3 bucket name: use 3-63 lowercase letters, digits, dots, or hyphens")
	}
	return nil
}

// ValidateS3Prefix rejects path traversal and unsafe characters in an S3 key prefix.
func ValidateS3Prefix(prefix string) error {
	if len(prefix) > 512 {
		return errors.New("S3 prefix is too long")
	}
	if strings.Contains(prefix, "..") || strings.ContainsAny(prefix, "\\?#") || hasHeaderControlChars(prefix) {
		return errors.New("invalid S3 prefix: path traversal and special characters are not allowed")
	}
	return nil
}

// NormalizeS3Prefix normalizes a validated prefix for joining with an archive filename.
func NormalizeS3Prefix(prefix string) string {
	p := strings.TrimSpace(prefix)
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func hasHeaderControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
