package api

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// importAppCert replaces app.example.com's certificate with an uploaded one
// expiring in days.
func importAppCert(t *testing.T, srv *Server, days int) {
	t.Helper()
	exp := time.Now().Add(time.Duration(days) * 24 * time.Hour)
	certPEM, keyPEM := selfSignedPEM(t, exp, "app.example.com")
	if err := srv.db.UpsertCertificate(&models.Certificate{
		ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"},
		CertPEM: certPEM, KeyPEM: keyPEM, ExpiresAt: exp, Source: models.CertSourceImported,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewCertificate_importedNeedsConfirmation(t *testing.T) {
	tests := []struct {
		name       string
		keep       bool
		replace    bool
		wantStatus int
		wantRenew  bool
		wantKept   bool
	}{
		{name: "refused without confirmation", wantStatus: http.StatusConflict},
		{name: "kept and unconfirmed stays kept", keep: true, wantStatus: http.StatusConflict, wantKept: true},
		{name: "confirmed replaces", replace: true, wantStatus: http.StatusOK, wantRenew: true},
		{name: "confirmed replace releases keep", keep: true, replace: true, wantStatus: http.StatusOK, wantRenew: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &renewingIssuer{}
			f, srv := seedCertFixture(t, issuer, true)
			importAppCert(t, srv, 60)
			if tc.keep {
				if err := srv.db.SetCertKeepImported("app.example.com", true); err != nil {
					t.Fatal(err)
				}
			}
			w := doRequest(t, f.handler, "POST", "/api/v1/certificates/renew",
				map[string]any{"host": "app.example.com", "replace_imported": tc.replace}, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if w.Code == http.StatusConflict && !strings.Contains(w.Body.String(), `"code":"imported"`) {
				t.Errorf("409 body lacks code imported: %s", w.Body.String())
			}
			if got := len(issuer.renewed) == 1; got != tc.wantRenew {
				t.Errorf("renewed = %v, want renew=%v", issuer.renewed, tc.wantRenew)
			}
			kept, err := srv.db.KeptImportedHosts()
			if err != nil {
				t.Fatal(err)
			}
			if kept["app.example.com"] != tc.wantKept {
				t.Errorf("kept = %v, want %v", kept["app.example.com"], tc.wantKept)
			}
		})
	}
}

func TestKeepDomainCertificate(t *testing.T) {
	tests := []struct {
		name       string
		imported   bool
		body       map[string]any
		wantStatus int
	}{
		{name: "keep uploaded", imported: true, body: map[string]any{"keep": true}, wantStatus: http.StatusOK},
		{name: "release uploaded", imported: true, body: map[string]any{"keep": false}, wantStatus: http.StatusOK},
		{name: "acme cert cannot be kept", body: map[string]any{"keep": true}, wantStatus: http.StatusConflict},
		{name: "keep is required", imported: true, body: map[string]any{}, wantStatus: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := seedCertFixture(t, &renewingIssuer{}, true)
			if tc.imported {
				importAppCert(t, srv, 20)
			}
			path := "/api/v1/domains/" + strconv.FormatInt(f.ids["app"], 10) + "/certificate/keep"
			w := doRequest(t, f.handler, "PUT", path, tc.body, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if w.Code != http.StatusOK {
				return
			}
			info := listCerts(t, f)["app.example.com"]
			keep := tc.body["keep"].(bool)
			if info.KeepImported != keep {
				t.Errorf("keep_imported = %v, want %v", info.KeepImported, keep)
			}
			// Kept: no renewal date, and 20 days left already warns.
			if keep && (info.RenewAfter != nil || info.State != certStateExpiring) {
				t.Errorf("kept cert: renew_after=%v state=%s, want none and expiring", info.RenewAfter, info.State)
			}
			if !keep && (info.RenewAfter == nil || info.State != certStateValid) {
				t.Errorf("released cert: renew_after=%v state=%s, want a date and valid", info.RenewAfter, info.State)
			}
		})
	}
}

func TestListCertificates_trust(t *testing.T) {
	f, _ := seedCertFixture(t, nil, true)
	certs := listCerts(t, f)
	app := certs["app.example.com"]
	if !app.SelfSigned || app.Trusted {
		t.Errorf("self-signed fixture: self_signed=%v trusted=%v, want true/false", app.SelfSigned, app.Trusted)
	}
}

func TestDownloadDomainCertificate(t *testing.T) {
	f, srv := seedCertFixture(t, nil, true)
	importAppCert(t, srv, 60)
	stored, err := srv.db.GetCertificate("app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	id := func(sub string) string { return strconv.FormatInt(f.ids[sub], 10) }
	tests := []struct {
		name, path   string
		wantStatus   int
		wantBody     string
		wantFilename string
	}{
		{name: "fullchain by default", path: "/api/v1/domains/" + id("app") + "/certificate/download", wantStatus: http.StatusOK, wantBody: stored.CertPEM, wantFilename: "app.example.com-fullchain.pem"},
		{name: "private key", path: "/api/v1/domains/" + id("app") + "/certificate/download?part=key", wantStatus: http.StatusOK, wantBody: stored.KeyPEM, wantFilename: "app.example.com-privkey.pem"},
		{name: "wildcard consumer gets the zone cert", path: "/api/v1/domains/" + id("w1") + "/certificate/download", wantStatus: http.StatusOK, wantFilename: "_wildcard.example.com-fullchain.pem"},
		{name: "bad part", path: "/api/v1/domains/" + id("app") + "/certificate/download?part=csr", wantStatus: http.StatusBadRequest},
		{name: "no cert yet", path: "/api/v1/domains/" + id("new") + "/certificate/download", wantStatus: http.StatusNotFound},
		{name: "tls off", path: "/api/v1/domains/" + id("off") + "/certificate/download", wantStatus: http.StatusNotFound},
		{name: "unknown domain", path: "/api/v1/domains/99999/certificate/download", wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, f.handler, "GET", tc.path, nil, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if w.Code != http.StatusOK {
				return
			}
			if tc.wantBody != "" && w.Body.String() != tc.wantBody {
				t.Errorf("body does not match the stored PEM")
			}
			if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, tc.wantFilename) {
				t.Errorf("Content-Disposition = %q, want %q", cd, tc.wantFilename)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Error("download must not be cached")
			}
		})
	}
	entries, _, err := srv.db.ListAuditLog(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var keyAudits int
	for _, e := range entries {
		if e.Action == "cert_downloaded" && strings.Contains(e.Details, "private key") {
			keyAudits++
		}
	}
	if keyAudits != 1 {
		t.Errorf("private key downloads audited %d times, want 1", keyAudits)
	}
}
