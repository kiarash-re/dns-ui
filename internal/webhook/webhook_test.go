package webhook

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
