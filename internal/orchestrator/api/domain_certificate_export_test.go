package api

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// readZip returns the files of a ZIP body by name.
func readZip(t *testing.T, body []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("response is not a ZIP: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(b)
	}
	return files
}

// zipModes returns the Unix permission bits of each ZIP entry by name.
func zipModes(t *testing.T, body []byte) map[string]fs.FileMode {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("response is not a ZIP: %v", err)
	}
	modes := map[string]fs.FileMode{}
	for _, f := range zr.File {
		modes[f.Name] = f.Mode().Perm()
	}
	return modes
}

func TestExportDomainCertificate(t *testing.T) {
	f, srv := seedCertFixture(t, nil, true)
	exp := time.Now().Add(60 * 24 * time.Hour)
	leaf, key := selfSignedPEM(t, exp, "app.example.com")
	intermediate, _ := selfSignedPEM(t, exp, "Test Intermediate")
	if err := srv.db.UpsertCertificate(&models.Certificate{
		ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"},
		CertPEM: leaf + intermediate, KeyPEM: key, ExpiresAt: exp, Source: models.CertSourceImported,
	}); err != nil {
		t.Fatal(err)
	}
	id := func(sub string) string { return strconv.FormatInt(f.ids[sub], 10) }
	path := func(sub string) string { return "/api/v1/domains/" + id(sub) + "/certificate/export" }

	tests := []struct {
		name         string
		path         string
		body         any
		wantStatus   int
		wantFiles    []string
		wantFilename string
		wantError    string
	}{
		{name: "zip without key", path: path("app"), body: map[string]any{"format": "zip"}, wantStatus: http.StatusOK,
			wantFiles: []string{"cert.pem", "chain.pem", "fullchain.pem"}, wantFilename: "app.example.com-certificate.zip"},
		{name: "zip with key", path: path("app"), body: map[string]any{"format": "zip", "include_key": true}, wantStatus: http.StatusOK,
			wantFiles: []string{"cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"}, wantFilename: "app.example.com-certificate.zip"},
		{name: "wildcard consumer gets the zone cert", path: path("w1"), body: map[string]any{"format": "zip"}, wantStatus: http.StatusOK,
			wantFiles: []string{"cert.pem", "chain.pem", "fullchain.pem"}, wantFilename: "_wildcard.example.com-certificate.zip"},
		{name: "pfx not supported", path: path("app"), body: map[string]any{"format": "pfx", "include_key": true}, wantStatus: http.StatusBadRequest, wantError: "not supported"},
		{name: "unknown format", path: path("app"), body: map[string]any{"format": "tar"}, wantStatus: http.StatusBadRequest},
		{name: "format required", path: path("app"), body: map[string]any{}, wantStatus: http.StatusBadRequest},
		{name: "no cert yet", path: path("new"), body: map[string]any{"format": "zip"}, wantStatus: http.StatusNotFound},
		{name: "tls off", path: path("off"), body: map[string]any{"format": "zip"}, wantStatus: http.StatusNotFound},
		{name: "unknown domain", path: "/api/v1/domains/99999/certificate/export", body: map[string]any{"format": "zip"}, wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, f.handler, "POST", tc.path, tc.body, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantError != "" && !strings.Contains(w.Body.String(), tc.wantError) {
				t.Errorf("error body %q lacks %q", w.Body.String(), tc.wantError)
			}
			if w.Code != http.StatusOK {
				return
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/zip" {
				t.Errorf("Content-Type = %q, want application/zip", ct)
			}
			if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, tc.wantFilename) {
				t.Errorf("Content-Disposition = %q, want attachment %q", cd, tc.wantFilename)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Error("export must not be cached")
			}
			files := readZip(t, w.Body.Bytes())
			var names []string
			for n := range files {
				names = append(names, n)
			}
			sort.Strings(names)
			if strings.Join(names, ",") != strings.Join(tc.wantFiles, ",") {
				t.Fatalf("archive has %v, want %v", names, tc.wantFiles)
			}
			for name, mode := range zipModes(t, w.Body.Bytes()) {
				want := fs.FileMode(0o644)
				if name == "privkey.pem" {
					want = 0o600
				}
				if mode != want {
					t.Errorf("%s has mode %o, want %o", name, mode, want)
				}
			}
			if tc.path != path("app") {
				return
			}
			if files["cert.pem"] != leaf {
				t.Errorf("cert.pem is not the leaf:\n%s", files["cert.pem"])
			}
			if files["chain.pem"] != intermediate {
				t.Errorf("chain.pem is not the intermediate:\n%s", files["chain.pem"])
			}
			if files["fullchain.pem"] != leaf+intermediate {
				t.Errorf("fullchain.pem is not the stored chain")
			}
			if k, ok := files["privkey.pem"]; ok && k != key {
				t.Errorf("privkey.pem is not the stored key")
			}
		})
	}

	entries, _, err := srv.db.ListAuditLog(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var withKey, withoutKey int
	for _, e := range entries {
		if e.Action != "cert_exported" {
			continue
		}
		if strings.Contains(e.Details, "BEGIN") || strings.Contains(e.Details, strings.TrimSpace(key)) {
			t.Errorf("audit detail carries key material: %q", e.Details)
		}
		switch {
		case strings.Contains(e.Details, "private key included") && strings.HasPrefix(e.Details, "zip export"):
			withKey++
		case strings.Contains(e.Details, "no private key") && strings.HasPrefix(e.Details, "zip export"):
			withoutKey++
		default:
			t.Errorf("audit detail names neither format nor key flag: %q", e.Details)
		}
	}
	// Exports that were refused (pfx, missing cert) are not logged.
	if withKey != 1 || withoutKey != 2 {
		t.Errorf("exports audited with key %d, without key %d; want 1 and 2", withKey, withoutKey)
	}
}

func TestExportDomainCertificate_getNotAllowed(t *testing.T) {
	f, _ := seedCertFixture(t, nil, true)
	w := doRequest(t, f.handler, "GET", "/api/v1/domains/"+strconv.FormatInt(f.ids["app"], 10)+"/certificate/export", nil, f.cookie)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET export: status = %d, want 405", w.Code)
	}
}

func TestSplitCertChain(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour)
	a, key := selfSignedPEM(t, exp, "a.example.com")
	b, _ := selfSignedPEM(t, exp, "b.example.com")
	c, _ := selfSignedPEM(t, exp, "c.example.com")
	tests := []struct {
		name, in, leaf, chain string
	}{
		{"leaf only", a, a, ""},
		{"leaf and two intermediates", a + b + c, a, b + c},
		{"key block skipped", key + a + b, a, b},
		{"text around blocks", "subject=a\n" + a + "\n\nissuer=b\n" + b, a, b},
		{"empty", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leaf, chain := splitCertChain(tc.in)
			if leaf != tc.leaf || chain != tc.chain {
				t.Errorf("splitCertChain: leaf=%q chain=%q", leaf, chain)
			}
		})
	}
}
