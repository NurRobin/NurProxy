package db

import (
	"errors"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestUpsertCertificate_roundtrip_decryptsKey(t *testing.T) {
	d := testDB(t)

	cert := &models.Certificate{
		ID:        "cert-1",
		Host:      "app.example.com",
		Names:     []string{"app.example.com", "www.app.example.com"},
		CertPEM:   "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----",
		KeyPEM:    "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
		ExpiresAt: time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second),
	}
	if err := d.UpsertCertificate(cert); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	got, err := d.GetCertificate("app.example.com")
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if got.KeyPEM != cert.KeyPEM {
		t.Errorf("key roundtrip failed: got %q", got.KeyPEM)
	}
	if got.CertPEM != cert.CertPEM {
		t.Errorf("cert roundtrip failed")
	}
	if len(got.Names) != 2 || got.Names[1] != "www.app.example.com" {
		t.Errorf("names = %v", got.Names)
	}
}

func TestUpsertCertificate_keyEncryptedAtRest(t *testing.T) {
	d := testDB(t)

	secret := "VERY-SECRET-PRIVATE-KEY-MATERIAL"
	cert := &models.Certificate{ID: "c", Host: "h.example.com", CertPEM: "C", KeyPEM: secret}
	if err := d.UpsertCertificate(cert); err != nil {
		t.Fatal(err)
	}

	var stored string
	if err := d.sql.QueryRow("SELECT key_pem_enc FROM certificates WHERE host = ?", "h.example.com").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == secret {
		t.Fatal("private key stored in plaintext")
	}
	if stored == "" {
		t.Fatal("encrypted key empty")
	}
}

func TestUpsertCertificate_reissueOverwrites(t *testing.T) {
	d := testDB(t)

	c1 := &models.Certificate{ID: "c1", Host: "h.example.com", CertPEM: "OLD", KeyPEM: "K1"}
	if err := d.UpsertCertificate(c1); err != nil {
		t.Fatal(err)
	}
	c2 := &models.Certificate{ID: "c1", Host: "h.example.com", CertPEM: "NEW", KeyPEM: "K2"}
	if err := d.UpsertCertificate(c2); err != nil {
		t.Fatal(err)
	}

	got, err := d.GetCertificate("h.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.CertPEM != "NEW" || got.KeyPEM != "K2" {
		t.Errorf("reissue did not overwrite: cert=%q key=%q", got.CertPEM, got.KeyPEM)
	}

	certs, err := d.ListCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Errorf("expected 1 cert after reissue, got %d", len(certs))
	}
}

// TestUpsertCertificate_source covers the import provenance (#80): an imported
// bundle keeps its source until a later upsert (an ACME renewal) replaces it,
// and an unset source is stored as acme.
func TestUpsertCertificate_source(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		want   string
	}{
		{name: "unset defaults to acme", writes: []string{""}, want: models.CertSourceACME},
		{name: "imported", writes: []string{models.CertSourceImported}, want: models.CertSourceImported},
		{name: "renewal replaces import", writes: []string{models.CertSourceImported, models.CertSourceACME}, want: models.CertSourceACME},
		{name: "re-import over acme", writes: []string{models.CertSourceACME, models.CertSourceImported}, want: models.CertSourceImported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			for _, source := range tc.writes {
				c := &models.Certificate{ID: "h.example.com", Host: "h.example.com", CertPEM: "C", KeyPEM: "K", Source: source}
				if err := d.UpsertCertificate(c); err != nil {
					t.Fatalf("UpsertCertificate(%q): %v", source, err)
				}
			}
			got, err := d.GetCertificate("h.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if got.Source != tc.want {
				t.Errorf("source = %q, want %q", got.Source, tc.want)
			}
		})
	}
}

func TestCertificatesDueForRenewal_window(t *testing.T) {
	d := testDB(t)

	soon := &models.Certificate{ID: "s", Host: "soon.example.com", CertPEM: "C", KeyPEM: "K",
		ExpiresAt: time.Now().Add(10 * 24 * time.Hour)}
	later := &models.Certificate{ID: "l", Host: "later.example.com", CertPEM: "C", KeyPEM: "K",
		ExpiresAt: time.Now().Add(90 * 24 * time.Hour)}
	if err := d.UpsertCertificate(soon); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertCertificate(later); err != nil {
		t.Fatal(err)
	}

	due, err := d.CertificatesDueForRenewal(30 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].Host != "soon.example.com" {
		t.Errorf("due = %v, want [soon.example.com]", hosts(due))
	}
}

func TestDeleteCertificate(t *testing.T) {
	d := testDB(t)
	if err := d.UpsertCertificate(&models.Certificate{ID: "c", Host: "h.example.com", CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteCertificate("h.example.com"); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if err := d.DeleteCertificate("h.example.com"); err == nil {
		t.Error("expected error deleting non-existent certificate")
	}
}

// TestReplaceCertificateIfUnchanged is the store half of the import race
// (#80): an ACME result is only written while the row still holds the cert the
// order started from.
func TestReplaceCertificateIfUnchanged(t *testing.T) {
	tests := []struct {
		name     string
		stored   string // "" = no row
		prior    string
		wantSave bool
	}{
		{name: "first issuance, still no row", prior: "", wantSave: true},
		{name: "first issuance, import landed", stored: "IMPORTED", prior: "", wantSave: false},
		{name: "renewal, row unchanged", stored: "OLD", prior: "OLD", wantSave: true},
		{name: "renewal, import replaced the row", stored: "IMPORTED", prior: "OLD", wantSave: false},
		{name: "renewal, row deleted meanwhile", prior: "OLD", wantSave: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			if tc.stored != "" {
				if err := d.UpsertCertificate(&models.Certificate{ID: "h.example.com", Host: "h.example.com", CertPEM: tc.stored, KeyPEM: "K", Source: models.CertSourceImported}); err != nil {
					t.Fatal(err)
				}
			}
			saved, err := d.ReplaceCertificateIfUnchanged(&models.Certificate{ID: "h.example.com", Host: "h.example.com", CertPEM: "ACME", KeyPEM: "K2"}, tc.prior)
			if err != nil {
				t.Fatalf("ReplaceCertificateIfUnchanged: %v", err)
			}
			if saved != tc.wantSave {
				t.Fatalf("saved = %v, want %v", saved, tc.wantSave)
			}
			got, err := d.GetCertificate("h.example.com")
			switch {
			case tc.wantSave:
				if err != nil || got.CertPEM != "ACME" {
					t.Errorf("after save: cert=%v err=%v, want ACME", got, err)
				}
			case tc.stored != "":
				if err != nil || got.CertPEM != tc.stored || got.Source != models.CertSourceImported {
					t.Errorf("refused save changed the stored cert: %+v err=%v", got, err)
				}
			default:
				if err == nil {
					t.Errorf("refused save created a row: %+v", got)
				}
			}
		})
	}
}

// TestImportCertificateForDomain checks that the import write is refused for a
// domain that is gone or being deleted, so teardown cannot miss the new row.
func TestImportCertificateForDomain(t *testing.T) {
	tests := []struct {
		name    string
		status  models.DomainStatus
		missing bool
		wantErr error
	}{
		{name: "active domain", status: models.DomainStatusActive},
		{name: "deleting domain", status: models.DomainStatusDeleting, wantErr: ErrDomainDeleting},
		{name: "domain row gone", status: models.DomainStatusActive, missing: true, wantErr: ErrDomainDeleting},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mustNoErr(t, d.CreateProvider(&models.Provider{ID: "p", Type: "cloudflare", Name: "CF", Config: `{}`}))
			mustNoErr(t, d.CreateZone(&models.Zone{ID: "z", ProviderID: "p", ExternalID: "e", Name: "example.com"}))
			mustNoErr(t, d.CreateAgent(&models.Agent{ID: "a", Name: "A", FQDN: "a.example.com"}))
			mustNoErr(t, d.CreateServer(&models.Server{ID: "s", AgentID: "a", Name: "S", Address: "10.0.0.1"}))
			dom := &models.Domain{Subdomain: "app", ZoneID: "z", ServerID: "s", Port: 80, Status: tc.status}
			mustNoErr(t, d.CreateDomain(dom))
			id := dom.ID
			if tc.missing {
				id += 100
			}

			err := d.ImportCertificateForDomain(id, &models.Certificate{ID: "app.example.com", Host: "app.example.com", CertPEM: "C", KeyPEM: "K", Source: models.CertSourceImported})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			_, gErr := d.GetCertificate("app.example.com")
			if stored := gErr == nil; stored != (tc.wantErr == nil) {
				t.Errorf("certificate stored = %v, want %v", stored, tc.wantErr == nil)
			}
		})
	}
}

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func hosts(certs []models.Certificate) []string {
	out := make([]string, len(certs))
	for i, c := range certs {
		out[i] = c.Host
	}
	return out
}

// TestCertStatus covers migration 42: failures accumulate per host, an import
// or adoption records its origin and clears the failure, and a successful
// order clears the row.
func TestCertStatus(t *testing.T) {
	d := testDB(t)
	at := time.Now().UTC().Truncate(time.Second)

	steps := []struct {
		name     string
		do       func() error
		wantRow  bool
		wantErr  string
		attempts int
		origin   string
	}{
		{"first failure", func() error { return d.RecordCertFailure("a.example.com", "dns 403", at) }, true, "dns 403", 1, ""},
		{"second failure", func() error { return d.RecordCertFailure("a.example.com", "rate limited", at) }, true, "rate limited", 2, ""},
		{"adoption clears the failure", func() error { return d.SetCertOrigin("a.example.com", "edge1:/etc/letsencrypt/live/a/fullchain.pem") }, true, "", 0, "edge1:/etc/letsencrypt/live/a/fullchain.pem"},
		{"renewal failure keeps the origin", func() error { return d.RecordCertFailure("a.example.com", "timeout", at) }, true, "timeout", 1, "edge1:/etc/letsencrypt/live/a/fullchain.pem"},
		{"success clears the row", func() error { return d.ClearCertStatus("a.example.com") }, false, "", 0, ""},
		{"clearing a missing row is a no-op", func() error { return d.ClearCertStatus("a.example.com") }, false, "", 0, ""},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		all, err := d.ListCertStatus()
		if err != nil {
			t.Fatalf("%s: ListCertStatus: %v", s.name, err)
		}
		row, ok := all["a.example.com"]
		if ok != s.wantRow {
			t.Fatalf("%s: row present = %v, want %v", s.name, ok, s.wantRow)
		}
		if !ok {
			continue
		}
		if row.LastError != s.wantErr || row.Attempts != s.attempts || row.AdoptedFrom != s.origin {
			t.Errorf("%s: got %+v", s.name, row)
		}
		if s.wantErr != "" && !row.LastErrorAt.Equal(at) {
			t.Errorf("%s: last_error_at = %v, want %v", s.name, row.LastErrorAt, at)
		}
	}
	if err := d.RecordCertFailure("", "x", at); err == nil {
		t.Error("a failure without a host must be rejected")
	}
}

func TestListCertificateMetaAndBackoffs(t *testing.T) {
	d := testDB(t)
	if err := d.UpsertCertificate(&models.Certificate{ID: "a", Host: "a.example.com", Names: []string{"a.example.com"}, CertPEM: "C", KeyPEM: "secret", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	certs, err := d.ListCertificateMeta()
	if err != nil || len(certs) != 1 {
		t.Fatalf("ListCertificateMeta = %v, %v", certs, err)
	}
	if certs[0].KeyPEM != "" || certs[0].ExpiresAt.IsZero() || certs[0].Source != models.CertSourceACME {
		t.Errorf("meta row: %+v", certs[0])
	}

	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if err := d.UpsertCertBackoff(&CertBackoff{Host: "a.example.com", Attempts: 2, NextAttemptAt: past, LastError: "limit"}); err != nil {
		t.Fatal(err)
	}
	all, err := d.ListCertBackoffs()
	if err != nil {
		t.Fatal(err)
	}
	if b := all["a.example.com"]; b.Attempts != 2 || !b.NextAttemptAt.Equal(past) || b.LastError != "limit" {
		t.Errorf("elapsed backoff must still be listed: %+v", b)
	}
}

func TestSetCertKeepImported(t *testing.T) {
	const host = "h.example.com"
	tests := []struct {
		name     string
		writes   []string // sources stored before the keep switch
		after    []string // sources stored after keep=true
		wantErr  error
		wantKept bool
	}{
		{name: "imported is kept", writes: []string{models.CertSourceImported}, wantKept: true},
		{name: "re-import keeps the flag", writes: []string{models.CertSourceImported}, after: []string{models.CertSourceImported}, wantKept: true},
		{name: "acme replacement resets the flag", writes: []string{models.CertSourceImported}, after: []string{models.CertSourceACME}, wantKept: false},
		{name: "acme cert cannot be kept", writes: []string{models.CertSourceACME}, wantErr: ErrCertNotImported},
		{name: "no cert", wantErr: ErrCertNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			store := func(sources []string) {
				for _, source := range sources {
					c := &models.Certificate{ID: host, Host: host, CertPEM: "C", KeyPEM: "K", Source: source}
					if err := d.UpsertCertificate(c); err != nil {
						t.Fatalf("UpsertCertificate(%q): %v", source, err)
					}
				}
			}
			store(tc.writes)
			err := d.SetCertKeepImported(host, true)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SetCertKeepImported err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SetCertKeepImported: %v", err)
			}
			store(tc.after)
			kept, err := d.KeptImportedHosts()
			if err != nil {
				t.Fatal(err)
			}
			if kept[host] != tc.wantKept {
				t.Errorf("kept = %v, want %v", kept[host], tc.wantKept)
			}
		})
	}
}

func TestSetCertKeepImported_release(t *testing.T) {
	d := testDB(t)
	c := &models.Certificate{ID: "h", Host: "h", CertPEM: "C", KeyPEM: "K", Source: models.CertSourceImported}
	if err := d.UpsertCertificate(c); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCertKeepImported("h", true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCertKeepImported("h", false); err != nil {
		t.Fatal(err)
	}
	kept, err := d.KeptImportedHosts()
	if err != nil {
		t.Fatal(err)
	}
	if kept["h"] {
		t.Error("host still kept after release")
	}
}

// TestCertificateHosts checks that hosts are listed without decrypting keys:
// a row whose key no longer decrypts still counts as on file.
func TestCertificateHosts(t *testing.T) {
	tests := []struct {
		name    string
		hosts   []string
		corrupt string
		want    []string
	}{
		{name: "empty"},
		{name: "two hosts", hosts: []string{"a.example.com", "b.example.com"}, want: []string{"a.example.com", "b.example.com"}},
		{name: "undecryptable key", hosts: []string{"a.example.com"}, corrupt: "a.example.com", want: []string{"a.example.com"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			for _, h := range tc.hosts {
				if err := d.UpsertCertificate(&models.Certificate{ID: h, Host: h, CertPEM: "C", KeyPEM: "K"}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.corrupt != "" {
				if _, err := d.sql.Exec(`UPDATE certificates SET key_pem_enc = 'not-ciphertext' WHERE host = ?`, tc.corrupt); err != nil {
					t.Fatal(err)
				}
				if _, err := d.GetCertificate(tc.corrupt); err == nil {
					t.Fatal("corrupted key still decrypts; test proves nothing")
				}
			}
			got, err := d.CertificateHosts()
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("CertificateHosts = %v, want %v", got, tc.want)
			}
			for _, h := range tc.want {
				if !got[h] {
					t.Errorf("missing %s in %v", h, got)
				}
			}
		})
	}
}
