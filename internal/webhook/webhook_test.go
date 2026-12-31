package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestSignAndVerify(t *testing.T) {
	secret := "top-secret-key"
	ts := "1797035559"
	body := []byte(`{"event":"quota_reached","data":{"client_id":1}}`)

	sig := Sign(secret, ts, body)
	if !Verify(secret, ts, body, sig) {
		t.Fatalf("expected signature %q to verify", sig)
	}
	if Verify("wrong-secret", ts, body, sig) {
		t.Fatal("wrong secret verified")
	}
	if Verify(secret, "1797035560", body, sig) {
		t.Fatal("wrong timestamp verified")
	}
	if Verify(secret, ts, []byte(`{"tampered":true}`), sig) {
		t.Fatal("tampered body verified")
	}
}

func TestSSRFBlocksPrivateAndMetadataURLs(t *testing.T) {
	bad := []string{
		"http://127.0.0.1:8080/hook",
		"http://[::1]/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/hook",
		"http://192.168.1.1/hook",
		"http://localhost/hook",
		"http://metadata.internal/hook",
		"ftp://example.com/hook",
		"https://user:pass@example.com/hook",
	}
	for _, u := range bad {
		if _, err := probe.ValidateWebhookURL(u, false); err == nil {
			t.Fatalf("expected SSRF validation to reject %q", u)
		}
	}
	if _, err := probe.ValidateWebhookURL("https://hooks.example.com/dns-ui", false); err != nil {
		t.Fatalf("expected public URL to pass: %v", err)
	}
}

func TestSendTestAndRetryWithSignature(t *testing.T) {
	var attempts atomic.Int32
	var gotEvent, gotSig, gotTS string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotEvent = r.Header.Get("X-DNS-UI-Event")
		gotSig = r.Header.Get("X-DNS-UI-Signature")
		gotTS = r.Header.Get("X-DNS-UI-Timestamp")
		gotBody = b
		if n < 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Without allowLoopback, loopback server must be blocked.
	strict := New(nil, nil)
	if _, err := strict.SendTest(context.Background(), &store.Webhook{URL: srv.URL, Secret: "s1"}); err == nil {
		t.Fatal("expected strict dispatcher to block loopback webhook URL")
	}

	// With allowLoopback, test delivery & retry work and verify HMAC signature.
	d := New(nil, nil, WithAllowLoopback(true), WithBackoffs([]time.Duration{10 * time.Millisecond, 20 * time.Millisecond}))
	h := &store.Webhook{ID: 1, Name: "bot", URL: srv.URL, Secret: "s1", Enabled: true}
	d.deliverWithRetry(context.Background(), h, EventQuotaReached, map[string]any{"client_id": 7})

	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}
	if gotEvent != EventQuotaReached {
		t.Fatalf("event = %q, want %q", gotEvent, EventQuotaReached)
	}
	if !Verify("s1", gotTS, gotBody, gotSig) {
		t.Fatalf("received webhook signature did not verify: ts=%q sig=%q", gotTS, gotSig)
	}
}

func TestEmitRacesCloseWithoutPanic(t *testing.T) {
	d := New(nil, nil)
	d.db = &store.DB{} // Emit only needs a non-nil handle; the queue is never drained here
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				d.Emit(EventTest, map[string]any{"n": j})
			}
		}()
	}
	d.Close()
	wg.Wait()
}

func TestWebhookSignedRetries(t *testing.T) {
	const secret = "shop-signing-secret"
	var attempts atomic.Int32
	var deliveries sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		ts := r.Header.Get("X-DNSUI-Timestamp")
		sec, err := strconv.ParseInt(ts, 10, 64)
		if err != nil || time.Since(time.Unix(sec, 0)).Abs() > time.Minute {
			t.Errorf("missing or stale timestamp %q", ts)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(append([]byte(ts+"."), body...))
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-DNSUI-Signature") != want || r.Header.Get("X-DNS-UI-Signature") != want || r.Header.Get("X-DNS-UI-Timestamp") != ts {
			t.Error("new and legacy headers must authenticate the same timestamp and exact body")
		}
		id := r.Header.Get("X-DNS-UI-Delivery")
		if id == "" {
			t.Error("missing delivery ID")
		}
		deliveries.Store(id, true)
		attempts.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	d := New(nil, nil, WithAllowLoopback(true), WithBackoffs([]time.Duration{time.Millisecond, 2 * time.Millisecond}))
	d.deliverWithRetry(context.Background(), &store.Webhook{URL: srv.URL, Secret: secret}, "commercial.client_renewed", nil)
	n := 0
	deliveries.Range(func(_, _ any) bool { n++; return true })
	if attempts.Load() != 3 || n != 1 {
		t.Fatalf("got %d attempts for %d deliveries", attempts.Load(), n)
	}
}

func TestWebhookRejectsUnsafeTargets(t *testing.T) {
	d := New(nil, nil)
	for _, target := range []string{"http://127.9.8.7", "http://[::1]", "http://[::ffff:127.0.0.1]", "https://169.254.169.254", "http://[fe80::1]", "http://10.2.3.4", "https://172.31.0.1", "http://192.168.10.1", "https://[fd00::1]", "file:///etc/hosts", "ftp://example.com"} {
		if _, err := d.SendTest(context.Background(), &store.Webhook{URL: target}); err == nil {
			t.Errorf("accepted %s", target)
		}
	}
}

func TestWebhookRedactsTransportErrorsAndLogs(t *testing.T) {
	const secret = "private-hook-credential"
	var logs bytes.Buffer
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	d := New(nil, slog.New(slog.NewTextHandler(&logs, nil)), WithAllowLoopback(true), WithBackoffs(nil))
	h := &store.Webhook{URL: srv.URL + "/" + secret + "?token=" + secret, Secret: secret, Name: secret}
	if _, err := d.SendTest(context.Background(), h); err == nil || strings.Contains(err.Error(), secret) {
		t.Error("transport error missing or exposed secret")
	}
	d.deliverWithRetry(context.Background(), h, EventTest, nil)
	if logs.Len() == 0 || strings.Contains(logs.String(), secret) {
		t.Error("delivery log missing or exposed secret")
	}
}

func TestWebhookNoRedirectForwarding(t *testing.T) {
	var hits atomic.Int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer dst.Close()
	src := httptest.NewServer(http.RedirectHandler(dst.URL, 307))
	defer src.Close()
	d := New(nil, nil, WithAllowLoopback(true))
	if _, err := d.SendTest(context.Background(), &store.Webhook{URL: src.URL, Secret: "key"}); err == nil || hits.Load() != 0 {
		t.Fatal("webhook forwarded to redirect target")
	}
}

func TestWebhookCommercialSubscriptions(t *testing.T) {
	for _, event := range []string{"commercial.client_provisioned", "commercial.client_renewed", "commercial.client_ip_updated"} {
		if !ValidEvent(event) {
			t.Errorf("cannot subscribe to %s", event)
		}
	}
}

func TestWebhookCommercialRequiresSecret(t *testing.T) {
	var signed, unsigned, legacy atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-DNS-UI-Event") == EventQuotaWarning {
			legacy.Add(1)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || !Verify("secret", r.Header.Get("X-DNS-UI-Timestamp"), body, r.Header.Get("X-DNS-UI-Signature")) {
			unsigned.Add(1)
			return
		}
		signed.Add(1)
	}))
	defer srv.Close()
	d := New(nil, nil, WithAllowLoopback(true), WithBackoffs(nil))
	wildcard := &store.Webhook{URL: srv.URL, Enabled: true, Events: []string{"*"}}
	d.deliverWithRetry(t.Context(), wildcard, EventQuotaWarning, nil)
	d.deliverWithRetry(t.Context(), wildcard, EventCommercialProvisioned, nil)
	d.deliverWithRetry(t.Context(), &store.Webhook{URL: srv.URL, Enabled: true, Events: []string{EventCommercialRenewed}}, EventCommercialRenewed, nil)
	wildcard.Secret = "secret"
	d.deliverWithRetry(t.Context(), wildcard, EventCommercialProvisioned, nil)
	if signed.Load() != 1 || unsigned.Load() != 0 || legacy.Load() != 1 {
		t.Fatalf("signed commercial=%d unsigned commercial=%d legacy=%d", signed.Load(), unsigned.Load(), legacy.Load())
	}
}

func TestWebhookVerifyTimestamped(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"event":"commercial.client_provisioned"}`)
	for _, tc := range []struct {
		name, ts string
		want     bool
	}{
		{"fresh", "1700000000", true},
		{"past boundary", "1699999700", true},
		{"future boundary", "1700000300", true},
		{"stale", "1699999699", false},
		{"future", "1700000301", false},
		{"malformed", "bad", false},
		{"absent", "", false},
	} {
		sig := Sign("secret", tc.ts, body)
		if got := VerifyTimestamped(body, "secret", sig, tc.ts, now, 5*time.Minute); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
	if VerifyTimestamped(body, "  ", Sign("  ", "1700000000", body), "1700000000", now, time.Minute) {
		t.Error("accepted a blank commercial signing secret")
	}
	sig := Sign("secret", "1700000000", body)
	if VerifyTimestamped([]byte("tampered"), "secret", sig, "1700000000", now, time.Minute) ||
		VerifyTimestamped(body, "secret", sig, "1700000001", now, time.Minute) {
		t.Error("accepted a modified payload or timestamp")
	}
}

func TestWebhookCommercialWildcardDispatch(t *testing.T) {
	db := store.OpenTestDB(t)
	var deliveries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deliveries.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != "/signed" || r.Header.Get("X-DNS-UI-Event") != EventCommercialProvisioned ||
			!VerifyTimestamped(body, "shop-secret", r.Header.Get("X-DNSUI-Signature"), r.Header.Get("X-DNSUI-Timestamp"), time.Now(), time.Minute) {
			t.Errorf("unexpected or unauthenticated delivery to %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	for name, secret := range map[string]string{"signed": "shop-secret", "unsigned": "", "blank": "  "} {
		if err := db.SaveWebhook(&store.Webhook{Name: name, URL: srv.URL + "/" + name, Secret: secret, Enabled: true, Events: []string{"*"}}); err != nil {
			t.Fatal(err)
		}
	}
	d := New(db, nil, WithAllowLoopback(true), WithBackoffs(nil))
	d.Start(t.Context())
	d.Emit(EventCommercialProvisioned, nil)
	d.Close()
	if deliveries.Load() != 1 {
		t.Fatalf("got %d deliveries, want one signed delivery", deliveries.Load())
	}
}
