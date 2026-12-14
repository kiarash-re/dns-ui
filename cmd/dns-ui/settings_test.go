package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type fakeSettingsStore struct {
	gen    config.General
	genRev string
	ssl    config.SSL
	admin  *store.Admin

	setAdminCalls    int
	putGeneralCalls  int
	putSSLCalls      int
	updateAdminCalls int

	setAdminErr    error
	putGeneralErr  error
	putSSLErr      error
	updateAdminErr error
}

func newFakeSettingsStore() *fakeSettingsStore {
	return &fakeSettingsStore{
		gen:    config.General{Port: 2053, Path: "/"},
		genRev: "1",
		ssl:    config.SSL{Method: "none"},
		admin:  &store.Admin{ID: 1, Username: "admin", TOTPSecret: "JBSWY3DPEHPK3PXP"},
	}
}

func (f *fakeSettingsStore) ReadGeneralRevision() (config.General, string, error) {
	return f.gen, f.genRev, nil
}

func (f *fakeSettingsStore) PutGeneralVersioned(gen config.General, expected string) (string, error) {
	f.putGeneralCalls++
	if f.putGeneralErr != nil {
		return "", f.putGeneralErr
	}
	f.gen = gen
	f.genRev = "2"
	return f.genRev, nil
}

func (f *fakeSettingsStore) ReadSSL() (config.SSL, error) {
	return f.ssl, nil
}

func (f *fakeSettingsStore) PutSSL(ssl config.SSL) error {
	f.putSSLCalls++
	if f.putSSLErr != nil {
		return f.putSSLErr
	}
	f.ssl = ssl
	return nil
}

func (f *fakeSettingsStore) FirstAdmin() (*store.Admin, error) {
	if f.admin == nil {
		return nil, store.ErrNotFound
	}
	cp := *f.admin
	return &cp, nil
}

func (f *fakeSettingsStore) SetAdmin(username, password string) error {
	f.setAdminCalls++
	if f.setAdminErr != nil {
		return f.setAdminErr
	}
	f.admin = &store.Admin{ID: 1, Username: username}
	return nil
}

func (f *fakeSettingsStore) UpdateAdmin(a *store.Admin) error {
	f.updateAdminCalls++
	if f.updateAdminErr != nil {
		return f.updateAdminErr
	}
	cp := *a
	f.admin = &cp
	return nil
}

func (f *fakeSettingsStore) totalWrites() int {
	return f.setAdminCalls + f.putGeneralCalls + f.putSSLCalls + f.updateAdminCalls
}

func TestApplySettingsInvalidPortPreventsAdminWrite(t *testing.T) {
	st := newFakeSettingsStore()
	var out bytes.Buffer

	err := applySettingsWithStore(st, settingsIn{
		user: "newadmin",
		pass: "validpassword123",
		port: 70000,
	}, &out)
	if err == nil {
		t.Fatal("expected error for invalid port")
	}
	if st.totalWrites() != 0 {
		t.Fatalf("expected 0 writes on invalid port, got %d (setAdmin=%d)", st.totalWrites(), st.setAdminCalls)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout on validation failure, got %q", out.String())
	}
}

func TestApplySettingsExplicitZeroPortRejected(t *testing.T) {
	st := newFakeSettingsStore()
	var out bytes.Buffer

	err := applySettingsWithStore(st, settingsIn{
		user:    "newadmin",
		pass:    "validpassword123",
		port:    0,
		portSet: true,
	}, &out)
	if err == nil {
		t.Fatal("expected error for explicit --port 0")
	}
	if st.totalWrites() != 0 {
		t.Fatalf("expected 0 writes on explicit --port 0, got %d", st.totalWrites())
	}
}

func TestApplySettingsInvalidSSLPreventsGeneralWrite(t *testing.T) {
	t.Run("unknown ssl method", func(t *testing.T) {
		st := newFakeSettingsStore()
		var out bytes.Buffer

		err := applySettingsWithStore(st, settingsIn{
			port: 8443,
			ssl:  "bogus",
		}, &out)
		if err == nil {
			t.Fatal("expected error for invalid ssl method")
		}
		if st.totalWrites() != 0 {
			t.Fatalf("expected 0 writes on invalid ssl method, got %d (putGeneral=%d)", st.totalWrites(), st.putGeneralCalls)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no stdout on failure, got %q", out.String())
		}
	})

	t.Run("http ssl without domain", func(t *testing.T) {
		st := newFakeSettingsStore()
		var out bytes.Buffer

		err := applySettingsWithStore(st, settingsIn{
			port: 8443,
			ssl:  "http",
		}, &out)
		if err == nil {
			t.Fatal("expected error for --ssl http without domain")
		}
		if st.totalWrites() != 0 {
			t.Fatalf("expected 0 writes when ssl requires domain, got %d (putGeneral=%d)", st.totalWrites(), st.putGeneralCalls)
		}
	})
}

func TestApplySettingsReset2FAPropagatesUpdateError(t *testing.T) {
	st := newFakeSettingsStore()
	st.updateAdminErr = errors.New("database read-only")
	var out bytes.Buffer

	err := applySettingsWithStore(st, settingsIn{
		reset2fa: true,
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "database read-only") {
		t.Fatalf("expected UpdateAdmin error, got %v", err)
	}
	if strings.Contains(out.String(), "Two-factor sign-in is off") {
		t.Fatalf("must not print 2FA success on UpdateAdmin error; got %q", out.String())
	}
}

func TestApplySettingsSaveErrorsDoNotPrintSuccess(t *testing.T) {
	t.Run("PutGeneralVersioned error", func(t *testing.T) {
		st := newFakeSettingsStore()
		st.putGeneralErr = store.ErrSettingConflict
		var out bytes.Buffer

		err := applySettingsWithStore(st, settingsIn{
			port: 8080,
		}, &out)
		if !errors.Is(err, store.ErrSettingConflict) {
			t.Fatalf("expected ErrSettingConflict, got %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no stdout on save error, got %q", out.String())
		}
	})

	t.Run("PutSSL error", func(t *testing.T) {
		st := newFakeSettingsStore()
		st.putSSLErr = errors.New("ssl write failed")
		var out bytes.Buffer

		err := applySettingsWithStore(st, settingsIn{
			domain: "panel.example.com",
			ssl:    "http",
		}, &out)
		if err == nil || !strings.Contains(err.Error(), "ssl write failed") {
			t.Fatalf("expected ssl write error, got %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no stdout on ssl write error, got %q", out.String())
		}
	})
}

func TestApplySettingsValidCombinedRequest(t *testing.T) {
	st := newFakeSettingsStore()
	var out bytes.Buffer

	err := applySettingsWithStore(st, settingsIn{
		user:     "superadmin",
		pass:     "verysecret123",
		port:     8443,
		path:     "secret",
		domain:   "panel.example.com",
		ssl:      "http",
		email:    "ops@example.com",
		reset2fa: true,
	}, &out)
	if err != nil {
		t.Fatalf("applySettingsWithStore: %v", err)
	}
	if st.admin.Username != "superadmin" || st.admin.TOTPSecret != "" {
		t.Fatalf("unexpected admin state: %+v", st.admin)
	}
	if st.gen.Port != 8443 || st.gen.Path != "/secret/" || st.gen.Domain != "panel.example.com" {
		t.Fatalf("unexpected general state: %+v", st.gen)
	}
	if st.ssl.Method != "http" || st.ssl.Email != "ops@example.com" {
		t.Fatalf("unexpected ssl state: %+v", st.ssl)
	}
	for _, want := range []string{"Sign-in changed.", "Panel address changed.", "SSL changed.", "Two-factor sign-in is off."} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in output, got %q", want, out.String())
		}
	}
}
