package panel

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/klauspost/compress/zstd"
)

// backupScheduleTestMux mounts backupScheduleRoutes() with the panel's real auth and superadmin RBAC middleware.
func backupScheduleTestMux(t *testing.T, w *webServer) http.Handler {
	t.Helper()
	m := http.NewServeMux()
	for _, rt := range w.backupScheduleRoutes() {
		if rt.Auth != "admin" {
			t.Fatalf("expected Auth=admin on %s %s, got %q", rt.Method, rt.Path, rt.Auth)
		}
		if rt.AllowReseller {
			t.Fatalf("backup schedule route %s %s must be superadmin-only", rt.Method, rt.Path)
		}
		m.HandleFunc(rt.Method+" /api/v1"+rt.Path, w.authed(w.requireSuperadmin(rt.h)))
	}
	return m
}

// verifySigV4 checks an incoming HTTP request's AWS Signature Version 4 header against expected credentials.
func verifySigV4(r *http.Request, body []byte, wantAccessKey, wantSecretKey, wantRegion string) error {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return fmt.Errorf("missing AWS4-HMAC-SHA256 prefix: %q", auth)
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if len(amzDate) != 16 || !strings.HasSuffix(amzDate, "Z") {
		return fmt.Errorf("invalid X-Amz-Date: %q", amzDate)
	}
	dateStamp := amzDate[:8]

	bodySum := sha256.Sum256(body)
	wantPayloadHash := hex.EncodeToString(bodySum[:])
	gotPayloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if gotPayloadHash != wantPayloadHash {
		return fmt.Errorf("X-Amz-Content-Sha256 mismatch: got %q want %q", gotPayloadHash, wantPayloadHash)
	}

	parts := strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ",")
	kv := map[string]string{}
	for _, part := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			kv[k] = v
		}
	}
	wantScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, wantRegion)
	wantCred := wantAccessKey + "/" + wantScope
	if kv["Credential"] != wantCred {
		return fmt.Errorf("Credential mismatch: got %q want %q", kv["Credential"], wantCred)
	}
	signedHeadersStr := kv["SignedHeaders"]
	if signedHeadersStr == "" {
		return fmt.Errorf("missing SignedHeaders")
	}
	signedHeaders := strings.Split(signedHeadersStr, ";")
	var canonicalHeaders strings.Builder
	for _, h := range signedHeaders {
		var val string
		if h == "host" {
			val = r.Host
		} else {
			val = strings.Join(r.Header.Values(h), ",")
		}
		canonicalHeaders.WriteString(h)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(val))
		canonicalHeaders.WriteByte('\n')
	}

	q := r.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qParts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			qParts = append(qParts, awsTestEncode(k)+"="+awsTestEncode(v))
		}
	}
	canonicalQuery := strings.Join(qParts, "&")

	canonicalURI := r.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalReq := strings.Join([]string{
		r.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeadersStr,
		gotPayloadHash,
	}, "\n")
	crHash := sha256.Sum256([]byte(canonicalReq))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		wantScope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	hmacSHA := func(key []byte, data string) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(data))
		return mac.Sum(nil)
	}
	kDate := hmacSHA([]byte("AWS4"+wantSecretKey), dateStamp)
	kRegion := hmacSHA(kDate, wantRegion)
	kService := hmacSHA(kRegion, "s3")
	kSigning := hmacSHA(kService, "aws4_request")
	wantSig := hex.EncodeToString(hmacSHA(kSigning, stringToSign))
	if kv["Signature"] != wantSig {
		return fmt.Errorf("signature mismatch: got %q want %q\ncanonicalReq:\n%s", kv["Signature"], wantSig, canonicalReq)
	}
	return nil
}

func awsTestEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type mockS3Server struct {
	srv         *httptest.Server
	mu          sync.Mutex
	objects     map[string][]byte
	deletedKeys []string
	putKeys     []string
	listCalls   int
	authErrs    []string
	redirectTo  string
	failBody    string
	failStatus  int
	pageSize    int
}

func newMockS3Server(t *testing.T, bucket, accessKey, secretKey, region string) *mockS3Server {
	t.Helper()
	m := &mockS3Server{objects: map[string][]byte{}}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		redirectTo := m.redirectTo
		failStatus := m.failStatus
		failBody := m.failBody
		pageSize := m.pageSize
		m.mu.Unlock()

		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return
		}
		if err := verifySigV4(r, body, accessKey, secretKey, region); err != nil {
			m.mu.Lock()
			m.authErrs = append(m.authErrs, fmt.Sprintf("%s %s: %v", r.Method, r.URL.RequestURI(), err))
			m.mu.Unlock()
			http.Error(w, "SignatureDoesNotMatch: "+err.Error(), http.StatusForbidden)
			return
		}
		if failStatus > 0 {
			w.WriteHeader(failStatus)
			_, _ = io.WriteString(w, failBody)
			return
		}

		bucketPrefix := "/" + bucket
		if !strings.HasPrefix(r.URL.Path, bucketPrefix) {
			http.Error(w, "NoSuchBucket", http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, bucketPrefix), "/")

		switch r.Method {
		case http.MethodPut:
			m.mu.Lock()
			m.objects[key] = append([]byte(nil), body...)
			m.putKeys = append(m.putKeys, key)
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			if r.URL.Query().Get("list-type") != "2" {
				http.Error(w, "expected list-type=2", http.StatusBadRequest)
				return
			}
			prefix := r.URL.Query().Get("prefix")
			cont := r.URL.Query().Get("continuation-token")
			type item struct {
				Key string `xml:"Key"`
			}
			type listResult struct {
				XMLName               xml.Name `xml:"ListBucketResult"`
				Contents              []item   `xml:"Contents"`
				IsTruncated           bool     `xml:"IsTruncated"`
				NextContinuationToken string   `xml:"NextContinuationToken,omitempty"`
			}
			m.mu.Lock()
			m.listCalls++
			var keys []string
			for k := range m.objects {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			m.mu.Unlock()
			sort.Strings(keys)

			start := 0
			if cont != "" {
				for i, k := range keys {
					if k == cont {
						start = i
						break
					}
				}
			}
			end := len(keys)
			res := listResult{}
			if pageSize > 0 && start+pageSize < end {
				end = start + pageSize
				res.IsTruncated = true
				res.NextContinuationToken = keys[end]
			}
			for _, k := range keys[start:end] {
				res.Contents = append(res.Contents, item{Key: k})
			}
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(res)

		case http.MethodDelete:
			m.mu.Lock()
			delete(m.objects, key)
			m.deletedKeys = append(m.deletedKeys, key)
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

// ---- DB-Independent Unit Tests (always run, never skipped) ----

func TestBackupScheduleValidation(t *testing.T) {
	validBase := func() config.BackupSchedule {
		return config.BackupSchedule{
			Enabled:    true,
			Cadence:    "daily",
			Retention:  7,
			Passphrase: "strong-backup-passphrase",
			S3: config.BackupS3Config{
				Enabled:   true,
				Endpoint:  "https://s3.example.com",
				Region:    "us-east-1",
				Bucket:    "dns-ui-backups",
				Prefix:    "prod/panel/",
				PathStyle: true,
				AccessKey: "AKIAEXAMPLE",
				SecretKey: "super-secret-s3-key",
			},
		}
	}

	if err := validBase().Validate(); err != nil {
		t.Fatalf("expected valid config to pass, got: %v", err)
	}

	t.Run("rejects_unencrypted_enabled", func(t *testing.T) {
		cfg := validBase()
		cfg.Passphrase = ""
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error when enabled without passphrase")
		}
	})

	t.Run("rejects_enabled_without_destinations", func(t *testing.T) {
		cfg := validBase()
		cfg.S3.Enabled = false
		cfg.Telegram.Enabled = false
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error when enabled with neither S3 nor Telegram enabled")
		}
	})

	t.Run("cadence_validation", func(t *testing.T) {
		for _, bad := range []string{"", "hourly", "monthly", "DAILY"} {
			cfg := validBase()
			cfg.Cadence = bad
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected error for cadence %q", bad)
			}
		}
		for _, good := range []string{"daily", "weekly"} {
			cfg := validBase()
			cfg.Cadence = good
			if err := cfg.Validate(); err != nil {
				t.Errorf("expected cadence %q to pass, got %v", good, err)
			}
		}
	})

	t.Run("retention_validation", func(t *testing.T) {
		for _, bad := range []int{-5, 0, 91, 365} {
			cfg := validBase()
			cfg.Retention = bad
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected error for retention %d", bad)
			}
		}
		for _, good := range []int{1, 7, 90} {
			cfg := validBase()
			cfg.Retention = good
			if err := cfg.Validate(); err != nil {
				t.Errorf("expected retention %d to pass, got %v", good, err)
			}
		}
	})

	t.Run("ssrf_and_scheme_endpoints_rejected", func(t *testing.T) {
		badEndpoints := []string{
			"http://169.254.169.254",
			"http://169.254.169.254/latest/meta-data/",
			"http://[fd00:ec2::254]",
			"http://[fd00:ec2::254]/latest/meta-data/",
			"http://metadata.google.internal",
			"http://metadata.goog",
			"http://127.0.0.1:9000",
			"http://localhost:9000",
			"http://[::1]:9000",
			"file:///etc/passwd",
			"ftp://s3.example.com",
			"https://user:pass@s3.example.com",
			"https://s3.example.com?foo=bar",
		}
		for _, ep := range badEndpoints {
			cfg := validBase()
			cfg.S3.Endpoint = ep
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected SSRF/invalid endpoint %q to be rejected", ep)
			}
		}
		// IMDS must remain rejected even when allowLoopback test seam is enabled.
		for _, imds := range []string{"http://169.254.169.254", "http://[fd00:ec2::254]"} {
			cfg := validBase()
			cfg.S3.Endpoint = imds
			if err := cfg.ValidateWithOptions(true); err == nil {
				t.Errorf("expected IMDS endpoint %q to be rejected even with allowLoopback=true", imds)
			}
		}
		// Loopback httptest endpoint is allowed with allowLoopback=true.
		cfg := validBase()
		cfg.S3.Endpoint = "http://127.0.0.1:19000"
		if err := cfg.ValidateWithOptions(true); err != nil {
			t.Errorf("expected loopback endpoint to pass with allowLoopback=true, got %v", err)
		}
	})

	t.Run("bucket_and_prefix_validation", func(t *testing.T) {
		for _, badBucket := range []string{"", "ab", "../escape", "Bad_Upper", "a..b", "bucket/sub", "-leading"} {
			cfg := validBase()
			cfg.S3.Bucket = badBucket
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected invalid bucket %q to be rejected", badBucket)
			}
		}
		for _, badPrefix := range []string{"../secret", "backups/../other", "..", "a\\b", "foo?bar"} {
			cfg := validBase()
			cfg.S3.Prefix = badPrefix
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected invalid prefix %q to be rejected", badPrefix)
			}
		}
	})
}

func TestBackupScheduleS3SigV4UnitUploadPruningRedirectsAndRedaction(t *testing.T) {
	const (
		bucket     = "dns-ui-backups"
		prefix     = "prod/panel/"
		accessKey  = "AKIA_UNIT_KEY_123"
		secretKey  = "SECRET_UNIT_S3_KEY_987"
		passphrase = "unit-passphrase-never-leak"
		region     = "eu-central-1"
	)

	s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
	s3Mock.pageSize = 2 // force multi-page ListObjectsV2 pagination with continuation-token
	s3Mock.objects[prefix+"dns-ui-backup-20260101-010000.tar.zst.enc"] = []byte("old-1")
	s3Mock.objects[prefix+"dns-ui-backup-20260102-010000.tar.zst.enc"] = []byte("old-2")
	s3Mock.objects[prefix+"dns-ui-backup-20260103-010000.tar.zst.enc"] = []byte("old-3")
	s3Mock.objects[prefix+"dns-ui-backup-20260104-010000.tar.zst.enc"] = []byte("old-4")
	s3Mock.objects[prefix+"keep-unrelated.txt"] = []byte("do-not-delete")

	s3cfg := config.BackupS3Config{
		Enabled:   true,
		Endpoint:  s3Mock.srv.URL,
		Region:    region,
		Bucket:    bucket,
		Prefix:    prefix,
		PathStyle: true,
		AccessKey: accessKey,
		SecretKey: secretKey,
	}

	// Build a real DNSUIENC1-encrypted tar.zst payload and verify upload + round-trip decryption.
	plainPayload := map[string][]byte{
		"backup.json": []byte(`{"version":2,"settings":[{"key":"general","value":{"domain":"panel.example.com"}}]}`),
	}
	var encBuf bytes.Buffer
	ew, err := newEncWriter(&encBuf, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	zw, err := zstd.NewWriter(ew)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for name, data := range plainPayload {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}

	archiveName := "dns-ui-backup-20260105-010000.tar.zst.enc"
	now := time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)
	deleted, err := uploadAndPruneBackupS3(
		context.Background(), s3cfg, 3, archiveName, encBuf.Bytes(),
		true, now, []string{passphrase, accessKey, secretKey},
	)
	if err != nil {
		t.Fatalf("uploadAndPruneBackupS3 failed: %v (authErrs=%v)", err, s3Mock.authErrs)
	}
	if len(s3Mock.authErrs) > 0 {
		t.Fatalf("SigV4 verification errors: %v", s3Mock.authErrs)
	}
	if s3Mock.listCalls < 2 {
		t.Fatalf("expected paginated ListObjectsV2 calls >= 2, got %d", s3Mock.listCalls)
	}
	wantDeleted := []string{
		prefix + "dns-ui-backup-20260101-010000.tar.zst.enc",
		prefix + "dns-ui-backup-20260102-010000.tar.zst.enc",
	}
	if !slices.Equal(deleted, wantDeleted) || !slices.Equal(s3Mock.deletedKeys, wantDeleted) {
		t.Fatalf("deleted keys mismatch: got=%v mock=%v want=%v", deleted, s3Mock.deletedKeys, wantDeleted)
	}
	if _, ok := s3Mock.objects[prefix+"keep-unrelated.txt"]; !ok {
		t.Fatal("unrelated object was deleted")
	}

	// Decrypt uploaded archive from mock S3 and verify exact round-trip payload.
	uploaded := s3Mock.objects[prefix+archiveName]
	if !bytes.HasPrefix(uploaded, []byte(encMagic)) {
		t.Fatalf("uploaded archive missing %q header", encMagic)
	}
	if drWrong, err := newEncReader(bytes.NewReader(uploaded), "wrong-passphrase"); err == nil {
		if _, rerr := io.ReadAll(drWrong); rerr == nil {
			t.Fatal("expected decryption with wrong passphrase to fail")
		}
	}
	dr, err := newEncReader(bytes.NewReader(uploaded), passphrase)
	if err != nil {
		t.Fatalf("newEncReader: %v", err)
	}
	zr, err := zstd.NewReader(dr)
	if err != nil {
		t.Fatalf("zstd.NewReader: %v", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	hdr, err := tr.Next()
	if err != nil || hdr.Name != "backup.json" {
		t.Fatalf("expected backup.json entry, got hdr=%+v err=%v", hdr, err)
	}
	gotJSON, err := io.ReadAll(tr)
	if err != nil || !bytes.Equal(gotJSON, plainPayload["backup.json"]) {
		t.Fatalf("decrypted backup.json mismatch: got=%q err=%v", string(gotJSON), err)
	}

	// Verify virtual-hosted URL construction and SigV4 signing for non-IP hostnames.
	vhCfg := config.BackupS3Config{
		Endpoint:  "https://s3.example.com",
		Region:    region,
		Bucket:    bucket,
		PathStyle: false,
		AccessKey: accessKey,
		SecretKey: secretKey,
	}
	vhURL, err := s3ObjectURL(vhCfg, false, prefix+archiveName, nil)
	if err != nil {
		t.Fatalf("s3ObjectURL virtual-hosted: %v", err)
	}
	if vhURL.Host != bucket+".s3.example.com" || vhURL.Path != "/"+prefix+archiveName {
		t.Fatalf("unexpected virtual-hosted URL: %s", vhURL.String())
	}

	// Verify redirects are disabled (not followed).
	s3Mock.mu.Lock()
	s3Mock.redirectTo = "http://169.254.169.254/latest/meta-data/"
	s3Mock.mu.Unlock()
	if _, err := uploadAndPruneBackupS3(context.Background(), s3cfg, 3, archiveName, encBuf.Bytes(), true, now, []string{passphrase, accessKey, secretKey}); err == nil {
		t.Fatal("expected HTTP redirect response to fail without following")
	}

	// Verify S3 error responses redact credentials and passphrase.
	s3Mock.mu.Lock()
	s3Mock.redirectTo = ""
	s3Mock.failStatus = http.StatusInternalServerError
	s3Mock.failBody = fmt.Sprintf("error access=%s secret=%s pass=%s", accessKey, secretKey, passphrase)
	s3Mock.mu.Unlock()
	_, err = uploadAndPruneBackupS3(context.Background(), s3cfg, 3, archiveName, encBuf.Bytes(), true, now, []string{passphrase, accessKey, secretKey})
	if err == nil {
		t.Fatal("expected error on HTTP 500 from S3")
	}
	for _, secret := range []string{accessKey, secretKey, passphrase} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("S3 error leaked secret %q: %v", secret, err)
		}
	}
}

func TestBackupScheduleSecretRedactionAndTelegramSizeLimitUnit(t *testing.T) {
	const (
		passphrase = "secret-passphrase-123"
		accessKey  = "AKIA_SECRET_ACCESS"
		secretKey  = "S3_SECRET_VALUE_999"
		botToken   = "123456:BOT-TOKEN-NEVER-LEAK"
	)

	// Public() must redact all secrets.
	cfg := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "weekly",
		Retention:  14,
		Passphrase: passphrase,
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  "https://s3.example.com",
			Region:    "us-east-1",
			Bucket:    "my-backups",
			Prefix:    "panel/",
			PathStyle: true,
			AccessKey: accessKey,
			SecretKey: secretKey,
		},
		Telegram: config.BackupTelegramConfig{Enabled: true, ChatID: "-100123"},
	}
	rawPub, err := json.Marshal(cfg.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{passphrase, accessKey, secretKey} {
		if strings.Contains(string(rawPub), secret) {
			t.Fatalf("BackupSchedulePublic JSON leaked secret %q: %s", secret, string(rawPub))
		}
	}
	if !cfg.Public().HasPassphrase || !cfg.Public().S3.HasAccessKey || !cfg.Public().S3.HasSecretKey {
		t.Fatalf("expected Has* flags true, got %+v", cfg.Public())
	}

	// Empty secret fields preserve existing secrets; non-empty replace them.
	merged := mergeBackupScheduleUpdate(cfg, backupSchedulePutInput{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  7,
		Passphrase: "",
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  "https://s3.example.com",
			Bucket:    "my-backups",
			AccessKey: "",
			SecretKey: secretMask,
		},
	})
	if merged.Passphrase != passphrase || merged.S3.AccessKey != accessKey || merged.S3.SecretKey != secretKey {
		t.Fatalf("merge failed to preserve secrets: %+v", merged)
	}

	// Telegram >49 MiB size-limit rejection without DB or leaking secrets.
	var p Panel
	oversized := make([]byte, tgPart+1)
	if err := p.uploadBackupTelegram(context.Background(), cfg, "dns-ui-backup-huge.tar.zst.enc", oversized); err == nil {
		t.Fatal("expected error for >49 MiB archive")
	} else {
		if !strings.Contains(strings.ToLower(err.Error()), "49") && !strings.Contains(strings.ToLower(err.Error()), "limit") {
			t.Fatalf("expected clear 49 MiB limit error, got: %v", err)
		}
		for _, secret := range []string{passphrase, accessKey, secretKey, botToken} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("size-limit error leaked secret %q: %v", secret, err)
			}
		}
	}

	// Telegram multipart sendDocument unit check against httptest.NewServer.
	var gotChat, gotName string
	var gotData []byte
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/sendDocument") {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f, hdr, err := r.FormFile("document")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		defer f.Close()
		gotChat = r.FormValue("chat_id")
		gotName = hdr.Filename
		gotData, _ = io.ReadAll(f)
		writeJSON(w, map[string]bool{"ok": true})
	}))
	defer tgSrv.Close()
	p.telegramAPIBase = tgSrv.URL
	sampleEnc := append([]byte(encMagic), []byte("encrypted-bytes")...)
	if err := p.tgDocument(context.Background(), config.Telegram{Token: botToken, ChatID: "-100123"}, "dns-ui-backup-20260105-010000.tar.zst.enc", bytes.NewReader(sampleEnc), "caption"); err != nil {
		t.Fatalf("tgDocument failed: %v", err)
	}
	if gotChat != "-100123" || gotName != "dns-ui-backup-20260105-010000.tar.zst.enc" || !bytes.Equal(gotData, sampleEnc) {
		t.Fatalf("unexpected Telegram multipart payload: chat=%q name=%q len=%d", gotChat, gotName, len(gotData))
	}

	// Redactor removes raw and URL-escaped secrets.
	rawErr := fmt.Sprintf("fail token=%s esc=%s pass=%s s3=%s/%s", botToken, url.QueryEscape(botToken), passphrase, accessKey, secretKey)
	redacted := redactBackupSecrets(rawErr, passphrase, accessKey, secretKey, botToken)
	for _, secret := range []string{botToken, url.QueryEscape(botToken), passphrase, accessKey, secretKey} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redactBackupSecrets leaked %q in %q", secret, redacted)
		}
	}
}

func TestBackupScheduleCadenceAndSchedulerUnit(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	if isBackupDue(config.BackupSchedule{Enabled: false, Cadence: "daily"}, now) {
		t.Fatal("disabled schedule must never be due")
	}
	if !isBackupDue(config.BackupSchedule{Enabled: true, Cadence: "daily", LastRunAt: 0}, now) {
		t.Fatal("enabled schedule with LastRunAt=0 must be due")
	}

	daily := config.BackupSchedule{Enabled: true, Cadence: "daily", LastRunAt: now.Add(-23 * time.Hour).Unix()}
	if isBackupDue(daily, now) {
		t.Fatal("daily backup should not be due after 23h")
	}
	daily.LastRunAt = now.Add(-24 * time.Hour).Unix()
	if !isBackupDue(daily, now) {
		t.Fatal("daily backup should be due at 24h")
	}

	weekly := config.BackupSchedule{Enabled: true, Cadence: "weekly", LastRunAt: now.Add(-6 * 24 * time.Hour).Unix()}
	if isBackupDue(weekly, now) {
		t.Fatal("weekly backup should not be due after 6d")
	}
	weekly.LastRunAt = now.Add(-7 * 24 * time.Hour).Unix()
	if !isBackupDue(weekly, now) {
		t.Fatal("weekly backup should be due at 7d")
	}

	// Single-flight mutex prevents overlapping runs without requiring a DB.
	p := &Panel{}
	rt := backupScheduleStateFor(p)
	if !rt.runMu.TryLock() {
		t.Fatal("expected initial TryLock to succeed")
	}
	res := p.RunBackupScheduleNow(context.Background(), false)
	rt.runMu.Unlock()
	if res.OK || !strings.Contains(strings.ToLower(res.Error), "progress") {
		t.Fatalf("expected already-in-progress error while lock held, got %+v", res)
	}

	// Scheduler exits cleanly on context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var exited atomic.Bool
	go func() {
		p.startBackupScheduler(ctx)
		exited.Store(true)
		close(done)
	}()
	cancel()
	select {
	case <-done:
		if !exited.Load() {
			t.Fatal("scheduler did not mark exit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("startBackupScheduler did not exit on context cancel")
	}
}

// ---- Full PostgreSQL Integration Tests (run when DNS_UI_TEST_DATABASE_URL is set) ----

func TestBackupScheduleS3SigV4UploadPruningAndRoundTripRestore(t *testing.T) {
	src := seedBackupPanel(t)
	wantCAFP := caFingerprint(t, src.Dir)

	const (
		bucket     = "dns-ui-backups"
		prefix     = "prod/panel/"
		accessKey  = "AKIA_TEST_KEY_123"
		secretKey  = "SECRET_S3_KEY_XYZ_987"
		region     = "eu-central-1"
		passphrase = "backup-encryption-passphrase-42"
	)

	s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
	s3Mock.objects[prefix+"dns-ui-backup-20260101-010000.tar.zst.enc"] = []byte("old-1")
	s3Mock.objects[prefix+"dns-ui-backup-20260102-010000.tar.zst.enc"] = []byte("old-2")
	s3Mock.objects[prefix+"dns-ui-backup-20260103-010000.tar.zst.enc"] = []byte("old-3")
	s3Mock.objects[prefix+"dns-ui-backup-20260104-010000.tar.zst.enc"] = []byte("old-4")
	s3Mock.objects[prefix+"keep-unrelated.txt"] = []byte("do-not-delete")

	backupScheduleStateFor(src).allowLoopback = true
	backupScheduleStateFor(src).now = func() time.Time {
		return time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)
	}

	cfg := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  3,
		Passphrase: passphrase,
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  s3Mock.srv.URL,
			Region:    region,
			Bucket:    bucket,
			Prefix:    prefix,
			PathStyle: true,
			AccessKey: accessKey,
			SecretKey: secretKey,
		},
	}
	if err := src.DB.PutJSON(config.KeyBackupSchedule, cfg); err != nil {
		t.Fatal(err)
	}

	res := src.RunBackupScheduleNow(context.Background(), false)
	if !res.OK || res.Status != "ok" || res.Error != "" {
		t.Fatalf("expected backup run to succeed, got %+v (authErrs=%v)", res, s3Mock.authErrs)
	}
	if len(s3Mock.authErrs) > 0 {
		t.Fatalf("SigV4 verification errors: %v", s3Mock.authErrs)
	}
	wantNewKey := prefix + "dns-ui-backup-20260105-010000.tar.zst.enc"
	if res.ArchiveName != "dns-ui-backup-20260105-010000.tar.zst.enc" {
		t.Fatalf("unexpected archive name: %q", res.ArchiveName)
	}
	if len(s3Mock.putKeys) != 1 || s3Mock.putKeys[0] != wantNewKey {
		t.Fatalf("unexpected PUT keys: %v", s3Mock.putKeys)
	}

	wantDeleted := []string{
		prefix + "dns-ui-backup-20260101-010000.tar.zst.enc",
		prefix + "dns-ui-backup-20260102-010000.tar.zst.enc",
	}
	if !slices.Equal(s3Mock.deletedKeys, wantDeleted) {
		t.Fatalf("deleted keys mismatch: got %v want %v", s3Mock.deletedKeys, wantDeleted)
	}
	if _, ok := s3Mock.objects[prefix+"keep-unrelated.txt"]; !ok {
		t.Fatal("unrelated S3 object was deleted during pruning")
	}

	// Verify uploaded object is DNSUIENC1-encrypted and round-trip restores into a fresh panel!
	uploaded := s3Mock.objects[wantNewKey]
	if !bytes.HasPrefix(uploaded, []byte(encMagic)) {
		t.Fatalf("uploaded backup does not start with %q magic header", encMagic)
	}
	if int64(len(uploaded)) != res.SizeBytes {
		t.Fatalf("size_bytes mismatch: got %d want %d", res.SizeBytes, len(uploaded))
	}

	dst, _ := openTestPanel(t)
	if err := dst.Restore(bytes.NewReader(uploaded), "wrong-passphrase"); err == nil {
		t.Fatal("expected Restore with wrong passphrase to fail")
	}
	if err := dst.Restore(bytes.NewReader(uploaded), passphrase); err != nil {
		t.Fatalf("Restore with correct passphrase failed: %v", err)
	}
	assertRestoredPanel(t, dst, wantCAFP, true)
}

func TestBackupScheduleTelegramUploadSizeLimitAndFailureAlert(t *testing.T) {
	src := seedBackupPanel(t)
	const (
		botToken   = "987654:SECRET-TG-BOT-TOKEN"
		chatID     = "-100123456789"
		passphrase = "tg-backup-passphrase-secret"
	)

	var (
		mu          sync.Mutex
		docChatID   string
		docFilename string
		docBytes    []byte
		alertTexts  []string
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			if err := r.ParseMultipartForm(64 << 20); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			f, hdr, err := r.FormFile("document")
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			defer f.Close()
			data, _ := io.ReadAll(f)
			mu.Lock()
			docChatID = r.FormValue("chat_id")
			docFilename = hdr.Filename
			docBytes = data
			mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var msg struct {
				ChatID string `json:"chat_id"`
				Text   string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&msg)
			mu.Lock()
			alertTexts = append(alertTexts, msg.Text)
			mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case strings.HasSuffix(r.URL.Path, "/getChat"):
			writeJSON(w, map[string]bool{"ok": true})

		default:
			http.NotFound(w, r)
		}
	}))
	defer tgSrv.Close()

	src.telegramAPIBase = tgSrv.URL
	if err := src.DB.PutJSON(config.KeyTelegram, config.Telegram{
		Enabled: true,
		Token:   botToken,
		ChatID:  "default-chat",
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  7,
		Passphrase: passphrase,
		Telegram: config.BackupTelegramConfig{
			Enabled: true,
			ChatID:  chatID,
		},
	}
	if err := src.DB.PutJSON(config.KeyBackupSchedule, cfg); err != nil {
		t.Fatal(err)
	}

	res := src.RunBackupScheduleNow(context.Background(), false)
	if !res.OK {
		t.Fatalf("expected Telegram backup upload to succeed, got %+v", res)
	}
	mu.Lock()
	gotChat, gotName, gotBytes := docChatID, docFilename, docBytes
	mu.Unlock()
	if gotChat != chatID {
		t.Fatalf("expected chat_id %q, got %q", chatID, gotChat)
	}
	if !strings.HasSuffix(gotName, ".tar.zst.enc") {
		t.Fatalf("expected .tar.zst.enc filename, got %q", gotName)
	}
	if !bytes.HasPrefix(gotBytes, []byte(encMagic)) {
		t.Fatalf("Telegram document payload missing %q magic header", encMagic)
	}

	// Verify scheduled failure triggers a Telegram alert with redacted error.
	const (
		s3Access = "AKIA_LEAK_CHECK"
		s3Secret = "S3_SECRET_DO_NOT_LEAK"
	)
	badS3 := newMockS3Server(t, "dns-ui-backups", s3Access, s3Secret, "us-east-1")
	badS3.failStatus = http.StatusInternalServerError
	badS3.failBody = fmt.Sprintf("boom access=%s secret=%s pass=%s token=%s", s3Access, s3Secret, passphrase, botToken)
	backupScheduleStateFor(src).allowLoopback = true

	failCfg := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  7,
		Passphrase: passphrase,
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  badS3.srv.URL,
			Region:    "us-east-1",
			Bucket:    "dns-ui-backups",
			PathStyle: true,
			AccessKey: s3Access,
			SecretKey: s3Secret,
		},
	}
	if err := src.DB.PutJSON(config.KeyBackupSchedule, failCfg); err != nil {
		t.Fatal(err)
	}

	failRes := src.RunBackupScheduleNow(context.Background(), true)
	if failRes.OK {
		t.Fatalf("expected scheduled run to fail against failing S3 mock")
	}
	for _, secret := range []string{s3Access, s3Secret, passphrase, botToken} {
		if strings.Contains(failRes.Error, secret) {
			t.Fatalf("run result error leaked secret %q: %s", secret, failRes.Error)
		}
	}
	mu.Lock()
	alerts := append([]string(nil), alertTexts...)
	mu.Unlock()
	if len(alerts) == 0 {
		t.Fatal("expected Telegram failure alert on scheduled run failure")
	}
	for _, secret := range []string{s3Access, s3Secret, passphrase, botToken} {
		if strings.Contains(alerts[0], secret) {
			t.Fatalf("Telegram failure alert leaked secret %q: %s", secret, alerts[0])
		}
	}
}

func TestBackupScheduleAPISecretRedactionPreservationAndRBAC(t *testing.T) {
	w, api, rootTok, g := setupIntegrityPanel(t)
	_, resellerTok := createTestReseller(t, w, api, rootTok, "reseller-backup", 5, 100, []int64{g.ID})
	if _, err := pki.LoadOrCreateCA(filepath.Join(w.p.Dir, "pki")); err != nil {
		t.Fatal(err)
	}
	if err := w.p.DB.PutJSON(config.KeyTelegram, config.Telegram{Enabled: true, Token: "111:TG-API-SECRET", ChatID: "999"}); err != nil {
		t.Fatal(err)
	}
	tgSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		writeJSON(rw, map[string]bool{"ok": true})
	}))
	defer tgSrv.Close()
	w.p.telegramAPIBase = tgSrv.URL

	const (
		passphrase = "api-passphrase-never-expose"
		accessKey  = "AKIA_API_NEVER_EXPOSE"
		secretKey  = "S3_SECRET_NEVER_EXPOSE"
	)
	s3Mock := newMockS3Server(t, "api-bucket", accessKey, secretKey, "us-east-1")
	backupScheduleStateFor(w.p).allowLoopback = true

	h := backupScheduleTestMux(t, w)
	doReq := func(method, path, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := doReq("GET", "/backup/schedule", "", ""); rec.Code != 401 {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}
	if rec := doReq("GET", "/backup/schedule", resellerTok, ""); rec.Code != 403 {
		t.Fatalf("expected 403 for reseller, got %d", rec.Code)
	}
	if rec := doReq("PUT", "/backup/schedule", resellerTok, `{}`); rec.Code != 403 {
		t.Fatalf("expected 403 for reseller PUT, got %d", rec.Code)
	}

	putBody, _ := json.Marshal(map[string]any{
		"enabled":    true,
		"cadence":    "weekly",
		"retention":  14,
		"passphrase": passphrase,
		"s3": map[string]any{
			"enabled":    true,
			"endpoint":   s3Mock.srv.URL,
			"region":     "us-east-1",
			"bucket":     "api-bucket",
			"prefix":     "panel/",
			"path_style": true,
			"access_key": accessKey,
			"secret_key": secretKey,
		},
		"telegram": map[string]any{
			"enabled": true,
			"chat_id": "999",
		},
	})
	rec := doReq("PUT", "/backup/schedule", rootTok, string(putBody))
	if rec.Code != 200 {
		t.Fatalf("PUT /backup/schedule failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{passphrase, accessKey, secretKey} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("PUT response leaked secret %q: %s", secret, rec.Body.String())
		}
	}

	getRec := doReq("GET", "/backup/schedule", rootTok, "")
	if getRec.Code != 200 {
		t.Fatalf("GET /backup/schedule failed: %d %s", getRec.Code, getRec.Body.String())
	}
	rawGet := getRec.Body.String()
	for _, secret := range []string{passphrase, accessKey, secretKey} {
		if strings.Contains(rawGet, secret) {
			t.Fatalf("GET response leaked secret %q: %s", secret, rawGet)
		}
	}
	var pub config.BackupSchedulePublic
	if err := json.Unmarshal(getRec.Body.Bytes(), &pub); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if !pub.Enabled || pub.Cadence != "weekly" || pub.Retention != 14 || !pub.HasPassphrase || !pub.S3.HasAccessKey || !pub.S3.HasSecretKey {
		t.Fatalf("unexpected public config: %+v", pub)
	}

	// Second PUT with empty secret fields MUST preserve stored secrets.
	putPreserve, _ := json.Marshal(map[string]any{
		"enabled":    true,
		"cadence":    "daily",
		"retention":  10,
		"passphrase": "",
		"s3": map[string]any{
			"enabled":    true,
			"endpoint":   s3Mock.srv.URL,
			"region":     "us-east-1",
			"bucket":     "api-bucket",
			"prefix":     "panel/",
			"path_style": true,
			"access_key": "",
			"secret_key": "",
		},
		"telegram": map[string]any{
			"enabled": true,
			"chat_id": "999",
		},
	})
	if rec2 := doReq("PUT", "/backup/schedule", rootTok, string(putPreserve)); rec2.Code != 200 {
		t.Fatalf("second PUT failed: %d %s", rec2.Code, rec2.Body.String())
	}
	stored, err := config.ReadBackupSchedule(w.p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Passphrase != passphrase || stored.S3.AccessKey != accessKey || stored.S3.SecretKey != secretKey {
		t.Fatalf("empty secret fields failed to preserve stored secrets: %+v", stored)
	}

	// POST /backup/schedule/test must test S3 + Telegram without uploading any backup object.
	testRec := doReq("POST", "/backup/schedule/test", rootTok, `{}`)
	if testRec.Code != 200 {
		t.Fatalf("POST /backup/schedule/test failed: %d %s", testRec.Code, testRec.Body.String())
	}
	if len(s3Mock.putKeys) != 0 {
		t.Fatalf("test endpoint must not upload a backup object, got puts=%v", s3Mock.putKeys)
	}
	if s3Mock.listCalls == 0 {
		t.Fatal("test endpoint did not issue signed ListObjectsV2 check")
	}

	// POST /backup/schedule/run triggers an immediate encrypted backup and persists status.
	runRec := doReq("POST", "/backup/schedule/run", rootTok, `{}`)
	if runRec.Code != 200 {
		t.Fatalf("POST /backup/schedule/run failed: %d %s", runRec.Code, runRec.Body.String())
	}
	for _, secret := range []string{passphrase, accessKey, secretKey, "111:TG-API-SECRET"} {
		if strings.Contains(runRec.Body.String(), secret) {
			t.Fatalf("run response leaked secret %q: %s", secret, runRec.Body.String())
		}
	}
	var runOut BackupRunResult
	if err := json.Unmarshal(runRec.Body.Bytes(), &runOut); err != nil {
		t.Fatalf("decode run response: %v", err)
	}
	if !runOut.OK || runOut.Status != "ok" || !strings.HasSuffix(runOut.ArchiveName, ".tar.zst.enc") || runOut.SizeBytes <= 0 || !runOut.Destinations["s3"].OK || !runOut.Destinations["telegram"].OK {
		t.Fatalf("unexpected run response: %+v", runOut)
	}
	// GET after run reflects last-run metadata and still redacts all secrets.
	getAfterRun := doReq("GET", "/backup/schedule", rootTok, "")
	var pubAfter config.BackupSchedulePublic
	if err := json.Unmarshal(getAfterRun.Body.Bytes(), &pubAfter); err != nil {
		t.Fatal(err)
	}
	if pubAfter.LastStatus != "ok" || pubAfter.LastRunAt <= 0 || pubAfter.LastArchiveName != runOut.ArchiveName || pubAfter.LastSizeBytes != runOut.SizeBytes {
		t.Fatalf("expected GET status updated after run, got %+v", pubAfter)
	}

	// Non-empty secret field replaces existing secret cleanly.
	const newPassphrase = "rotated-passphrase-value"
	putRotate, _ := json.Marshal(map[string]any{
		"enabled":    true,
		"cadence":    "daily",
		"retention":  10,
		"passphrase": newPassphrase,
		"s3": map[string]any{
			"enabled":    true,
			"endpoint":   s3Mock.srv.URL,
			"region":     "us-east-1",
			"bucket":     "api-bucket",
			"prefix":     "panel/",
			"path_style": true,
			"access_key": "",
			"secret_key": "",
		},
		"telegram": map[string]any{
			"enabled": true,
			"chat_id": "999",
		},
	})
	if recRotate := doReq("PUT", "/backup/schedule", rootTok, string(putRotate)); recRotate.Code != 200 {
		t.Fatalf("rotate PUT failed: %d %s", recRotate.Code, recRotate.Body.String())
	}
	storedAfterRotate, err := config.ReadBackupSchedule(w.p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if storedAfterRotate.Passphrase != newPassphrase || storedAfterRotate.S3.AccessKey != accessKey || storedAfterRotate.S3.SecretKey != secretKey {
		t.Fatalf("secret rotation failed: %+v", storedAfterRotate)
	}

	// Verify audit logs contain zero secrets.
	rows, _, _, err := w.p.DB.ListAudit(context.Background(), 0, "", "", 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for _, secret := range []string{passphrase, newPassphrase, accessKey, secretKey, "111:TG-API-SECRET"} {
			if strings.Contains(row.Details, secret) || strings.Contains(row.Event, secret) {
				t.Fatalf("audit log leaked secret %q: %+v", secret, row)
			}
		}
	}

	// Reject enabling without passphrase via PUT.
	_ = w.p.DB.PutJSON(config.KeyBackupSchedule, config.DefaultBackupSchedule())
	badPut := `{"enabled":true,"cadence":"daily","retention":7,"passphrase":"","telegram":{"enabled":true}}`
	if recBad := doReq("PUT", "/backup/schedule", rootTok, badPut); recBad.Code != 400 {
		t.Fatalf("expected 400 for enabling without passphrase, got %d %s", recBad.Code, recBad.Body.String())
	}
}

// ---- Phase 5 Review Regression Tests (C1, C2, I6, I7) ----

func TestBackupScheduleS3RetentionSafety(t *testing.T) {
	const (
		bucket     = "dns-ui-backups"
		prefix     = "prod/panel/"
		accessKey  = "AKIA_RETENTION_KEY"
		secretKey  = "SECRET_RETENTION_KEY"
		passphrase = "retention-passphrase"
		region     = "us-east-1"
	)

	makeCfg := func(endpoint string) config.BackupS3Config {
		return config.BackupS3Config{
			Enabled:   true,
			Endpoint:  endpoint,
			Region:    region,
			Bucket:    bucket,
			Prefix:    prefix,
			PathStyle: true,
			AccessKey: accessKey,
			SecretKey: secretKey,
		}
	}

	t.Run("manual_zzz_nested_and_relative_keys_never_deleted", func(t *testing.T) {
		s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
		// Valid scheduled backups (both 6-digit HHMMSS and 4-digit HHMM formats).
		old1 := prefix + "dns-ui-backup-20260101-010000.tar.zst.enc"
		old2 := prefix + "dns-ui-backup-20260102-010000.tar.zst.enc"
		keep3 := prefix + "dns-ui-backup-20260103-010000.tar.zst.enc"
		keep4 := prefix + "dns-ui-backup-20260104-0100.tar.zst.enc"
		// Non-matching manual, arbitrary, nested, and relative keys that must NEVER be pruned or counted.
		manualLow := prefix + "dns-ui-backup-000-manual.tar.zst.enc"
		zzzHigh := prefix + "dns-ui-backup-zzz.tar.zst.enc"
		nested := prefix + "dns-ui-backup-sub/dns-ui-backup-20260101-010000.tar.zst.enc"
		relDotDot := prefix + "dns-ui-backup-20260101-010000/../dns-ui-backup-20260101-010000.tar.zst.enc"
		relDot := prefix + "dns-ui-backup-./dns-ui-backup-20260101-010000.tar.zst.enc"

		for _, k := range []string{old1, old2, keep3, keep4, manualLow, zzzHigh, nested, relDotDot, relDot} {
			s3Mock.objects[k] = []byte("data-" + k)
		}

		archiveName := "dns-ui-backup-20260105-010000.tar.zst.enc"
		now := time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)
		deleted, err := uploadAndPruneBackupS3(
			context.Background(), makeCfg(s3Mock.srv.URL), 3, archiveName, []byte(encMagic+"payload"),
			true, now, []string{passphrase, accessKey, secretKey},
		)
		if err != nil {
			t.Fatalf("uploadAndPruneBackupS3 failed: %v", err)
		}

		wantDeleted := []string{old1, old2}
		if !slices.Equal(deleted, wantDeleted) || !slices.Equal(s3Mock.deletedKeys, wantDeleted) {
			t.Fatalf("deleted keys mismatch: got=%v mock=%v want=%v", deleted, s3Mock.deletedKeys, wantDeleted)
		}
		for _, mustKeep := range []string{keep3, keep4, prefix + archiveName, manualLow, zzzHigh, nested, relDotDot, relDot} {
			if _, ok := s3Mock.objects[mustKeep]; !ok {
				t.Errorf("protected key was unexpectedly deleted: %s", mustKeep)
			}
		}
	})

	t.Run("future_dated_keys_never_delete_newly_uploaded_key", func(t *testing.T) {
		s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
		old1 := prefix + "dns-ui-backup-20260101-010000.tar.zst.enc"
		future1 := prefix + "dns-ui-backup-20990101-010000.tar.zst.enc"
		future2 := prefix + "dns-ui-backup-20990102-010000.tar.zst.enc"
		s3Mock.objects[old1] = []byte("old-1")
		s3Mock.objects[future1] = []byte("future-1")
		s3Mock.objects[future2] = []byte("future-2")

		archiveName := "dns-ui-backup-20260105-010000.tar.zst.enc"
		uploadedKey := prefix + archiveName
		now := time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)

		deleted, err := uploadAndPruneBackupS3(
			context.Background(), makeCfg(s3Mock.srv.URL), 2, archiveName, []byte(encMagic+"payload"),
			true, now, []string{passphrase, accessKey, secretKey},
		)
		if err != nil {
			t.Fatalf("uploadAndPruneBackupS3 failed: %v", err)
		}
		if slices.Contains(deleted, uploadedKey) || slices.Contains(s3Mock.deletedKeys, uploadedKey) {
			t.Fatalf("newly uploaded key %s was deleted! deleted=%v", uploadedKey, deleted)
		}
		if _, ok := s3Mock.objects[uploadedKey]; !ok {
			t.Fatalf("newly uploaded key %s missing from bucket after pruning", uploadedKey)
		}
		wantDeleted := []string{old1}
		if !slices.Equal(deleted, wantDeleted) {
			t.Fatalf("expected only %v deleted, got %v", wantDeleted, deleted)
		}

		// Even with retention=1 and only future keys present, newly uploaded key must survive.
		s3Mock2 := newMockS3Server(t, bucket, accessKey, secretKey, region)
		s3Mock2.objects[future1] = []byte("future-1")
		deleted2, err := uploadAndPruneBackupS3(
			context.Background(), makeCfg(s3Mock2.srv.URL), 1, archiveName, []byte(encMagic+"payload"),
			true, now, []string{passphrase, accessKey, secretKey},
		)
		if err != nil {
			t.Fatalf("uploadAndPruneBackupS3 (retention=1) failed: %v", err)
		}
		if len(deleted2) != 0 || len(s3Mock2.deletedKeys) != 0 {
			t.Fatalf("expected 0 deletions when only newly uploaded and future key exist, got %v", deleted2)
		}
		if _, ok := s3Mock2.objects[uploadedKey]; !ok {
			t.Fatalf("newly uploaded key %s missing from bucket with retention=1", uploadedKey)
		}
	})

	t.Run("truncated_pagination_aborts_pruning_without_deleting", func(t *testing.T) {
		s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
		s3Mock.pageSize = 1
		// Populate more pages than maxS3ListPages so listing remains IsTruncated=true at page cap.
		base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := 0; i < maxS3ListPages+5; i++ {
			ts := base.Add(time.Duration(i) * time.Hour)
			k := prefix + "dns-ui-backup-" + ts.Format("20060102-150405") + ".tar.zst.enc"
			s3Mock.objects[k] = []byte("old")
		}

		archiveName := "dns-ui-backup-20260105-010000.tar.zst.enc"
		now := time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)
		deleted, err := uploadAndPruneBackupS3(
			context.Background(), makeCfg(s3Mock.srv.URL), 3, archiveName, []byte(encMagic+"payload"),
			true, now, []string{passphrase, accessKey, secretKey},
		)
		if err == nil {
			t.Fatalf("expected error when ListObjectsV2 hits page cap with IsTruncated=true, got nil (deleted=%d)", len(deleted))
		}
		if len(deleted) != 0 || len(s3Mock.deletedKeys) != 0 {
			t.Fatalf("must never delete any keys on truncated listing: deleted=%d mockDeleted=%d", len(deleted), len(s3Mock.deletedKeys))
		}
		if _, ok := s3Mock.objects[prefix+archiveName]; !ok {
			t.Fatal("newly uploaded object should still exist when pruning aborts")
		}
	})
}

func TestBackupScheduleHTTPSRequiredAndSafeS3Errors(t *testing.T) {
	t.Run("production_validation_rejects_plain_http_s3_endpoint", func(t *testing.T) {
		for _, ep := range []string{
			"http://s3.example.com",
			"http://s3.example.com:9000",
			"http://8.8.8.8:9000",
		} {
			cfg := config.BackupSchedule{
				Enabled:    true,
				Cadence:    "daily",
				Retention:  7,
				Passphrase: "strong-passphrase",
				S3: config.BackupS3Config{
					Enabled:   true,
					Endpoint:  ep,
					Region:    "us-east-1",
					Bucket:    "dns-ui-backups",
					PathStyle: true,
					AccessKey: "AKIAEXAMPLE",
					SecretKey: "SECRETEXAMPLE",
				},
			}
			if err := cfg.ValidateWithOptions(false); err == nil {
				t.Errorf("expected ValidateWithOptions(false) to reject plain http S3 endpoint %q", ep)
			}
			// Even with allowLoopback=true, non-loopback http:// endpoints must be rejected.
			if err := cfg.ValidateWithOptions(true); err == nil {
				t.Errorf("expected ValidateWithOptions(true) to reject non-loopback http S3 endpoint %q", ep)
			}
		}

		// Production https:// endpoint passes.
		httpsCfg := config.BackupSchedule{
			Enabled:    true,
			Cadence:    "daily",
			Retention:  7,
			Passphrase: "strong-passphrase",
			S3: config.BackupS3Config{
				Enabled:   true,
				Endpoint:  "https://s3.example.com",
				Region:    "us-east-1",
				Bucket:    "dns-ui-backups",
				PathStyle: true,
				AccessKey: "AKIAEXAMPLE",
				SecretKey: "SECRETEXAMPLE",
			},
		}
		if err := httpsCfg.ValidateWithOptions(false); err != nil {
			t.Errorf("expected https:// S3 endpoint to pass ValidateWithOptions(false), got: %v", err)
		}

		// Loopback http:// endpoint still passes when allowLoopback=true (test seam).
		loopCfg := httpsCfg
		loopCfg.S3.Endpoint = "http://127.0.0.1:19000"
		if err := loopCfg.ValidateWithOptions(true); err != nil {
			t.Errorf("expected loopback http:// S3 endpoint to pass with allowLoopback=true, got: %v", err)
		}
	})

	t.Run("s3_errors_use_fixed_categories_never_echo_raw_body", func(t *testing.T) {
		const (
			bucket     = "dns-ui-backups"
			accessKey  = "AKIA_BOUNDARY_ACCESS_KEY"
			secretKey  = "SECRET_BOUNDARY_VALUE_987654321"
			passphrase = "boundary-passphrase"
			region     = "us-east-1"
		)
		s3Mock := newMockS3Server(t, bucket, accessKey, secretKey, region)
		// Place secretKey across byte 256 so naive truncation + full-string redaction would leak a prefix!
		rawBody := strings.Repeat("Z", 248) + secretKey + " RAW_BODY_MARKER_NEVER_ECHO"
		s3Mock.failStatus = http.StatusForbidden
		s3Mock.failBody = rawBody

		s3cfg := config.BackupS3Config{
			Enabled:   true,
			Endpoint:  s3Mock.srv.URL,
			Region:    region,
			Bucket:    bucket,
			Prefix:    "prod/",
			PathStyle: true,
			AccessKey: accessKey,
			SecretKey: secretKey,
		}
		now := time.Date(2026, 1, 5, 1, 0, 0, 0, time.UTC)
		client := s3HTTPClient(true)

		checkSafeErr := func(op string, err error, wantSubstr string) {
			t.Helper()
			if err == nil {
				t.Fatalf("%s: expected error, got nil", op)
			}
			msg := err.Error()
			if !strings.Contains(msg, wantSubstr) {
				t.Errorf("%s: expected error containing %q, got %q", op, wantSubstr, msg)
			}
			for _, forbidden := range []string{"RAW_BODY_MARKER", secretKey[:8], secretKey, accessKey, "ZZZZZZ"} {
				if strings.Contains(msg, forbidden) {
					t.Errorf("%s: error leaked raw response body fragment %q: %q", op, forbidden, msg)
				}
			}
		}

		// PUT error
		_, putErr := uploadAndPruneBackupS3(context.Background(), s3cfg, 3, "dns-ui-backup-20260105-010000.tar.zst.enc", []byte(encMagic+"x"), true, now, []string{passphrase, accessKey, secretKey})
		checkSafeErr("PUT", putErr, "S3 PUT failed: HTTP 403")

		// ListObjectsV2 error
		_, listErr := s3ListBackupKeys(context.Background(), client, s3cfg, true, now, "prod/dns-ui-backup-", 0)
		checkSafeErr("ListObjectsV2", listErr, "S3 ListObjectsV2 failed: HTTP 403")

		// DELETE error
		s3Mock.mu.Lock()
		s3Mock.failStatus = http.StatusInternalServerError
		s3Mock.mu.Unlock()
		delErr := s3DeleteObject(context.Background(), client, s3cfg, true, now, "prod/dns-ui-backup-20260101-010000.tar.zst.enc")
		checkSafeErr("DELETE", delErr, "S3 DELETE failed: HTTP 500")
	})
}

func TestBackupSchedulePlaintextSnapshotStripsSecretsUnit(t *testing.T) {
	const (
		passphrase = "schedule-passphrase-secret-123"
		accessKey  = "AKIA_PLAINTEXT_LEAK_TEST"
		secretKey  = "SECRET_S3_PLAINTEXT_LEAK_TEST"
	)

	makeSnap := func() *backupSnapshot {
		sched := config.BackupSchedule{
			Enabled:    true,
			Cadence:    "daily",
			Retention:  14,
			Passphrase: passphrase,
			S3: config.BackupS3Config{
				Enabled:   true,
				Endpoint:  "https://s3.example.com",
				Region:    "eu-central-1",
				Bucket:    "dns-ui-backups",
				Prefix:    "prod/",
				PathStyle: true,
				AccessKey: accessKey,
				SecretKey: secretKey,
			},
			Telegram: config.BackupTelegramConfig{
				Enabled: true,
				ChatID:  "-100123456",
			},
			LastRunAt:       1700000000,
			LastStatus:      "ok",
			LastSizeBytes:   4096,
			LastArchiveName: "dns-ui-backup-20260105-010000.tar.zst.enc",
		}
		schedRaw, err := json.Marshal(sched)
		if err != nil {
			t.Fatal(err)
		}
		return &backupSnapshot{
			Version:   2,
			CreatedAt: time.Now().UTC(),
			Settings: []snapSetting{
				{Key: "general", Value: json.RawMessage(`{"domain":"panel.example.com"}`)},
				{Key: config.KeyBackupSchedule, Value: schedRaw},
			},
		}
	}

	// Plaintext export (password == "") MUST strip passphrase, s3.access_key, and s3.secret_key.
	plainSnap := makeSnap()
	if err := prepareBackupSnapshot(plainSnap, ""); err != nil {
		t.Fatalf("prepareBackupSnapshot(plain): %v", err)
	}
	plainJSON, err := json.Marshal(plainSnap)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{passphrase, accessKey, secretKey} {
		if strings.Contains(string(plainJSON), secret) {
			t.Fatalf("plaintext backup snapshot leaked secret %q: %s", secret, string(plainJSON))
		}
	}
	var gotPlain config.BackupSchedule
	for _, s := range plainSnap.Settings {
		if s.Key == config.KeyBackupSchedule {
			if err := json.Unmarshal(s.Value, &gotPlain); err != nil {
				t.Fatalf("unmarshal sanitized backup_schedule: %v", err)
			}
		}
	}
	if gotPlain.Passphrase != "" || gotPlain.S3.AccessKey != "" || gotPlain.S3.SecretKey != "" {
		t.Fatalf("expected secret fields stripped in plaintext snapshot, got %+v", gotPlain)
	}
	if !gotPlain.Enabled || gotPlain.Cadence != "daily" || gotPlain.Retention != 14 || gotPlain.S3.Bucket != "dns-ui-backups" || gotPlain.Telegram.ChatID != "-100123456" {
		t.Fatalf("non-secret backup_schedule fields altered in plaintext snapshot: %+v", gotPlain)
	}

	// Encrypted export (password != "") MUST preserve passphrase and S3 credentials.
	encSnap := makeSnap()
	if err := prepareBackupSnapshot(encSnap, "strong-archive-password"); err != nil {
		t.Fatalf("prepareBackupSnapshot(encrypted): %v", err)
	}
	var gotEnc config.BackupSchedule
	for _, s := range encSnap.Settings {
		if s.Key == config.KeyBackupSchedule {
			if err := json.Unmarshal(s.Value, &gotEnc); err != nil {
				t.Fatalf("unmarshal encrypted backup_schedule: %v", err)
			}
		}
	}
	if gotEnc.Passphrase != passphrase || gotEnc.S3.AccessKey != accessKey || gotEnc.S3.SecretKey != secretKey {
		t.Fatalf("encrypted backup snapshot failed to preserve secrets: %+v", gotEnc)
	}
}

func TestBackupSchedulePlaintextWriteBackupStripsSecrets(t *testing.T) {
	src := seedBackupPanel(t)
	const (
		passphrase = "db-schedule-passphrase-secret"
		accessKey  = "AKIA_DB_PLAINTEXT_TEST"
		secretKey  = "SECRET_DB_PLAINTEXT_TEST"
		encPw      = "archive-encryption-password"
	)

	sched := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  7,
		Passphrase: passphrase,
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  "https://s3.example.com",
			Region:    "us-east-1",
			Bucket:    "dns-ui-backups",
			Prefix:    "prod/",
			PathStyle: true,
			AccessKey: accessKey,
			SecretKey: secretKey,
		},
	}
	if err := src.DB.PutJSON(config.KeyBackupSchedule, sched); err != nil {
		t.Fatal(err)
	}

	readBackupJSON := func(raw []byte, password string) []byte {
		t.Helper()
		var r io.Reader = bytes.NewReader(raw)
		if password != "" {
			dr, err := newEncReader(r, password)
			if err != nil {
				t.Fatalf("newEncReader: %v", err)
			}
			r = dr
		}
		zr, err := zstd.NewReader(r)
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer zr.Close()
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				t.Fatal("backup.json not found in archive")
			}
			if err != nil {
				t.Fatalf("tar.Next: %v", err)
			}
			if h.Name == "backup.json" {
				b, err := io.ReadAll(tr)
				if err != nil {
					t.Fatalf("read backup.json: %v", err)
				}
				return b
			}
		}
	}

	// Plaintext WriteBackup must omit passphrase and S3 credentials.
	var plainBuf bytes.Buffer
	if err := src.WriteBackup(&plainBuf, ""); err != nil {
		t.Fatalf("WriteBackup(plaintext): %v", err)
	}
	plainJSON := readBackupJSON(plainBuf.Bytes(), "")
	for _, secret := range []string{passphrase, accessKey, secretKey} {
		if strings.Contains(string(plainJSON), secret) {
			t.Fatalf("plaintext WriteBackup leaked secret %q", secret)
		}
	}

	// Encrypted WriteBackup must preserve passphrase and S3 credentials.
	var encBuf bytes.Buffer
	if err := src.WriteBackup(&encBuf, encPw); err != nil {
		t.Fatalf("WriteBackup(encrypted): %v", err)
	}
	if !bytes.HasPrefix(encBuf.Bytes(), []byte(encMagic)) {
		t.Fatalf("encrypted WriteBackup missing %q prefix", encMagic)
	}
	encJSON := readBackupJSON(encBuf.Bytes(), encPw)
	var snap backupSnapshot
	if err := json.Unmarshal(encJSON, &snap); err != nil {
		t.Fatalf("unmarshal encrypted backup.json: %v", err)
	}
	var got config.BackupSchedule
	for _, s := range snap.Settings {
		if s.Key == config.KeyBackupSchedule {
			if err := json.Unmarshal(s.Value, &got); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got.Passphrase != passphrase || got.S3.AccessKey != accessKey || got.S3.SecretKey != secretKey {
		t.Fatalf("encrypted WriteBackup did not preserve backup_schedule secrets: %+v", got)
	}
}

func TestBackupScheduleConcurrentConfigWritesPreserveCredentialsAndStatus(t *testing.T) {
	p := &Panel{}
	rt := backupScheduleStateFor(p)

	var storeMu sync.Mutex
	stored := config.BackupSchedule{
		Enabled:    true,
		Cadence:    "daily",
		Retention:  7,
		Passphrase: "initial-passphrase",
		S3: config.BackupS3Config{
			Enabled:   true,
			Endpoint:  "https://s3.example.com",
			Region:    "us-east-1",
			Bucket:    "dns-ui-backups",
			AccessKey: "AKIA_INITIAL",
			SecretKey: "SECRET_INITIAL",
		},
	}

	readStore := func() (config.BackupSchedule, error) {
		storeMu.Lock()
		v := stored
		storeMu.Unlock()
		// Artificial delay between read and write exposes lost updates without cfgMu.
		time.Sleep(15 * time.Millisecond)
		return v, nil
	}
	writeStore := func(next config.BackupSchedule) error {
		storeMu.Lock()
		stored = next
		storeMu.Unlock()
		return nil
	}

	runTime := time.Date(2026, 1, 5, 12, 30, 0, 0, time.UTC)
	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: PUT /backup/schedule rotates credentials and disables schedule.
	go func() {
		defer wg.Done()
		_, err := rt.updateBackupSchedule(readStore, writeStore, func(cur config.BackupSchedule) (config.BackupSchedule, error) {
			return mergeBackupScheduleUpdate(cur, backupSchedulePutInput{
				Enabled:    false,
				Cadence:    "weekly",
				Retention:  14,
				Passphrase: "rotated-passphrase",
				S3: config.BackupS3Config{
					Enabled:   true,
					Endpoint:  "https://s3.example.com",
					Region:    "eu-central-1",
					Bucket:    "dns-ui-backups",
					AccessKey: "AKIA_ROTATED",
					SecretKey: "SECRET_ROTATED",
				},
			}), nil
		})
		if err != nil {
			t.Errorf("PUT updateBackupSchedule failed: %v", err)
		}
	}()

	// Goroutine 2: persistBackupScheduleRunStatus updates ONLY the 5 Last* status fields.
	go func() {
		defer wg.Done()
		_, err := rt.updateBackupSchedule(readStore, writeStore, func(cur config.BackupSchedule) (config.BackupSchedule, error) {
			return applyBackupScheduleRunStatus(cur, runTime, "ok", "", 98765, "dns-ui-backup-20260105-123000.tar.zst.enc"), nil
		})
		if err != nil {
			t.Errorf("status updateBackupSchedule failed: %v", err)
		}
	}()

	wg.Wait()

	// Both updates must survive: rotated credentials + disabled flag AND all 5 Last* status fields!
	if stored.Enabled {
		t.Fatal("concurrent run status write clobbered Enabled=false")
	}
	if stored.Passphrase != "rotated-passphrase" {
		t.Fatalf("concurrent run status write clobbered Passphrase: got %q", stored.Passphrase)
	}
	if stored.S3.AccessKey != "AKIA_ROTATED" || stored.S3.SecretKey != "SECRET_ROTATED" {
		t.Fatalf("concurrent run status write clobbered S3 credentials: %+v", stored.S3)
	}
	if stored.Cadence != "weekly" || stored.Retention != 14 {
		t.Fatalf("concurrent run status write clobbered schedule settings: cadence=%q retention=%d", stored.Cadence, stored.Retention)
	}
	if stored.LastRunAt != runTime.Unix() || stored.LastStatus != "ok" || stored.LastError != "" ||
		stored.LastSizeBytes != 98765 || stored.LastArchiveName != "dns-ui-backup-20260105-123000.tar.zst.enc" {
		t.Fatalf("concurrent PUT clobbered Last* status fields: %+v", stored)
	}
}
