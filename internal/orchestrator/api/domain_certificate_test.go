package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	orchtls "github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// selfSignedPEM mints a self-signed server cert for names, valid until notAfter.
func selfSignedPEM(t *testing.T, notAfter time.Time, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

// lockingIssuer stands in for the TLS renewer: busy simulates an ACME order
// holding the host lock.
type lockingIssuer struct {
	busy             bool
	locked, unlocked int
}

func (f *lockingIssuer) EnsureCertForHost(context.Context, string) error { return nil }

func (f *lockingIssuer) TryLockHost(string) (func(), bool) {
	if f.busy {
		return nil, false
	}
	f.locked++
	return func() { f.unlocked++ }, true
}

func TestImportDomainCertificate(t *testing.T) {
	inTwoMonths := time.Now().Add(60 * 24 * time.Hour)
	appCert, appKey := selfSignedPEM(t, inTwoMonths, "app.example.com")
	wildCert, wildKey := selfSignedPEM(t, inTwoMonths, "*.example.com", "example.com")
	soonCert, soonKey := selfSignedPEM(t, time.Now().Add(10*24*time.Hour), "app.example.com")
	otherCert, otherKey := selfSignedPEM(t, inTwoMonths, "other.example.com")

	tests := []struct {
		name        string
		domainID    string // "" = the seeded domain
		sslMode     models.SSLMode
		tlsPolicy   string
		cert, key   string
		noAuth      bool
		deleting    bool
		orderBusy   bool
		oversized   bool
		wantStatus  int
		wantWarning bool
	}{
		{name: "exact host", cert: appCert, key: appKey, wantStatus: http.StatusOK},
		{name: "wildcard", cert: wildCert, key: wildKey, wantStatus: http.StatusOK},
		{name: "combined pem in cert field", cert: appCert + appKey, key: appKey, wantStatus: http.StatusOK},
		{name: "inside renew window warns", cert: soonCert, key: soonKey, wantStatus: http.StatusOK, wantWarning: true},
		{name: "wrong host", cert: otherCert, key: otherKey, wantStatus: http.StatusBadRequest},
		{name: "mismatched key", cert: appCert, key: otherKey, wantStatus: http.StatusBadRequest},
		{name: "missing key", cert: appCert, wantStatus: http.StatusBadRequest},
		{name: "tls off", sslMode: models.SSLModeOff, cert: appCert, key: appKey, wantStatus: http.StatusConflict},
		{name: "self-acme", tlsPolicy: "self-acme", cert: appCert, key: appKey, wantStatus: http.StatusConflict},
		{name: "unknown domain", domainID: "999", cert: appCert, key: appKey, wantStatus: http.StatusNotFound},
		{name: "bad id", domainID: "abc", cert: appCert, key: appKey, wantStatus: http.StatusBadRequest},
		{name: "unauthenticated", noAuth: true, cert: appCert, key: appKey, wantStatus: http.StatusUnauthorized},
		{name: "domain being deleted", deleting: true, cert: appCert, key: appKey, wantStatus: http.StatusConflict},
		{name: "acme order in flight", orderBusy: true, cert: appCert, key: appKey, wantStatus: http.StatusConflict},
		{name: "oversized body", oversized: true, key: appKey, wantStatus: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			issuer := &lockingIssuer{busy: tc.orderBusy}
			srv.SetCertIssuer(issuer)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)

			database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`})
			database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"})
			database.CreateAgent(&models.Agent{ID: "agent-1", Name: "Agent", FQDN: "agent.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted})
			database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "S1", Address: "10.0.0.1"})
			sslMode := tc.sslMode
			if sslMode == "" {
				sslMode = models.SSLModeAuto
			}
			dom := &models.Domain{Subdomain: "app", ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: sslMode, Status: models.DomainStatusActive}
			dom.ProxyConfig.TLSPolicy = tc.tlsPolicy
			if err := database.CreateDomain(dom); err != nil {
				t.Fatalf("CreateDomain: %v", err)
			}
			if tc.deleting {
				if err := database.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
					t.Fatal(err)
				}
			}
			id := tc.domainID
			if id == "" {
				id = strconv.FormatInt(dom.ID, 10)
			}
			cert := tc.cert
			if tc.oversized {
				cert = strings.Repeat("A", 5<<20)
			}
			var cookies []*http.Cookie
			if !tc.noAuth {
				cookies = append(cookies, cookie)
			}

			w := doRequest(t, handler, "PUT", "/api/v1/domains/"+id+"/certificate",
				map[string]string{"cert_pem": cert, "key_pem": tc.key}, cookies...)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "PRIVATE KEY") {
				t.Fatal("response leaks private key material")
			}

			stored, err := database.GetCertificate("app.example.com")
			if tc.wantStatus != http.StatusOK {
				if err == nil {
					t.Fatalf("rejected import still stored a certificate")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetCertificate after import: %v", err)
			}
			if stored.Source != models.CertSourceImported || stored.ExpiresAt.IsZero() {
				t.Errorf("stored cert: source=%q expires=%v, want imported with expiry", stored.Source, stored.ExpiresAt)
			}
			// selfSignedPEM backdates NotBefore by an hour; issued_at must be that.
			if !stored.IssuedAt.Before(time.Now().Add(-30 * time.Minute)) {
				t.Errorf("issued_at = %v, want the leaf's NotBefore", stored.IssuedAt)
			}
			if issuer.locked != 1 || issuer.unlocked != 1 {
				t.Errorf("host lock taken %d / released %d times, want 1 / 1", issuer.locked, issuer.unlocked)
			}
			if strings.Contains(stored.CertPEM, "PRIVATE KEY") {
				t.Error("stored cert_pem contains private key material")
			}
			if !strings.Contains(stored.KeyPEM, "PRIVATE KEY") {
				t.Error("stored key missing")
			}

			var resp map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if _, warned := resp["warning"]; warned != tc.wantWarning {
				t.Errorf("warning present = %v, want %v (%v)", warned, tc.wantWarning, resp)
			}
		})
	}
}

// TestImportDomainCertificate_replacesIssuedCert checks that an import
// overwrites an ACME cert already on file for the host and audits the change.
func TestImportDomainCertificate_replacesIssuedCert(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`})
	database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"})
	database.CreateAgent(&models.Agent{ID: "agent-1", Name: "Agent", FQDN: "agent.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted})
	database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "S1", Address: "10.0.0.1"})
	dom := &models.Domain{Subdomain: "app", ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	if err := database.CreateDomain(dom); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if err := database.UpsertCertificate(&models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "OLD", KeyPEM: "OLD", ExpiresAt: time.Now().Add(80 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	certPEM, keyPEM := selfSignedPEM(t, time.Now().Add(60*24*time.Hour), "app.example.com")
	w := doRequest(t, handler, "PUT", "/api/v1/domains/"+strconv.FormatInt(dom.ID, 10)+"/certificate",
		map[string]string{"cert_pem": certPEM, "key_pem": keyPEM}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	stored, err := database.GetCertificate("app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if stored.CertPEM != certPEM || stored.Source != models.CertSourceImported {
		t.Errorf("import did not replace the issued cert: source=%q", stored.Source)
	}
	certs, err := database.ListCertificates()
	if err != nil || len(certs) != 1 {
		t.Fatalf("want exactly one stored cert after replace, got %d (%v)", len(certs), err)
	}

	entries, _, err := database.ListAuditLog(50, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "cert_imported" && e.EntityID == "app.example.com" {
			found = true
		}
	}
	if !found {
		t.Error("no cert_imported audit entry")
	}
}

// renewingIssuer stands in for the TLS renewer's RenewNow.
type renewingIssuer struct {
	lockingIssuer
	renewed []string
	err     error
	onRenew func(host string)
}

func (f *renewingIssuer) RenewNow(_ context.Context, host string) error {
	f.renewed = append(f.renewed, host)
	if f.onRenew != nil {
		f.onRenew(host)
	}
	return f.err
}

// certFixture seeds a zone with central-TLS domains app (cert on file), new
// (no cert, just created), co (cert-only, no cert), off (TLS off) and two
// wildcard domains w1/w2 sharing *.example.com.
type certFixture struct {
	handler http.Handler
	cookie  *http.Cookie
	ids     map[string]int64
}

func seedCertFixture(t *testing.T, issuer CertIssuer, acmeEmail bool) (*certFixture, *Server) {
	t.Helper()
	srv, database := testServer(t)
	if issuer != nil {
		srv.SetCertIssuer(issuer)
	}
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	if acmeEmail {
		if err := database.SetSetting("acme_email", "ops@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`})
	database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"})
	database.CreateAgent(&models.Agent{ID: "agent-1", Name: "Agent", FQDN: "agent.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted})
	database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "S1", Address: "10.0.0.1"})

	ids := map[string]int64{}
	add := func(sub string, mut func(*models.Domain)) {
		dom := &models.Domain{Subdomain: sub, ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
		if mut != nil {
			mut(dom)
		}
		if err := database.CreateDomain(dom); err != nil {
			t.Fatalf("CreateDomain %s: %v", sub, err)
		}
		ids[sub] = dom.ID
	}
	add("app", nil)
	add("new", nil)
	add("off", func(d *models.Domain) { d.SSLMode = models.SSLModeOff })
	add("w1", func(d *models.Domain) { d.ProxyConfig.TLSWildcard = true })
	add("w2", func(d *models.Domain) { d.ProxyConfig.TLSWildcard = true })
	add("co", func(d *models.Domain) { d.CertOnly = true; d.Port = 0 })

	appCert, _ := selfSignedPEM(t, time.Now().Add(60*24*time.Hour), "app.example.com")
	if err := database.UpsertCertificate(&models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: appCert, KeyPEM: "K", ExpiresAt: time.Now().Add(60 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	wildCert, _ := selfSignedPEM(t, time.Now().Add(10*24*time.Hour), "*.example.com")
	if err := database.UpsertCertificate(&models.Certificate{ID: "*.example.com", Host: "*.example.com", Names: []string{"*.example.com"}, IsWildcard: true, CertPEM: wildCert, KeyPEM: "K", ExpiresAt: time.Now().Add(10 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return &certFixture{handler: handler, cookie: cookie, ids: ids}, srv
}

func listCerts(t *testing.T, f *certFixture) map[string]certificateInfo {
	t.Helper()
	w := doRequest(t, f.handler, "GET", "/api/v1/certificates", nil, f.cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /certificates: %d %s", w.Code, w.Body.String())
	}
	var infos []certificateInfo
	if err := json.Unmarshal(w.Body.Bytes(), &infos); err != nil {
		t.Fatal(err)
	}
	out := map[string]certificateInfo{}
	for _, i := range infos {
		out[i.Host] = i
	}
	return out
}

func TestListCertificates(t *testing.T) {
	f, srv := seedCertFixture(t, nil, true)
	certs := listCerts(t, f)

	tests := []struct {
		host      string
		state     string
		domains   int
		shared    int
		certPath  bool
		hasExpiry bool
	}{
		{"app.example.com", certStateValid, 1, 0, false, true},
		{"*.example.com", certStateExpiring, 2, 2, false, true},
		{"new.example.com", certStatePending, 1, 0, false, false},
		{"co.example.com", certStatePending, 1, 0, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			c, ok := certs[tc.host]
			if !ok {
				t.Fatalf("host missing from list: %v", certs)
			}
			if c.State != tc.state {
				t.Errorf("state = %q, want %q", c.State, tc.state)
			}
			if len(c.DomainIDs) != tc.domains || len(c.Domains) != tc.domains {
				t.Errorf("domains = %v / %v, want %d", c.DomainIDs, c.Domains, tc.domains)
			}
			if c.SharedWith != tc.shared {
				t.Errorf("shared_with = %d, want %d", c.SharedWith, tc.shared)
			}
			if (c.CertPath != "") != tc.certPath {
				t.Errorf("cert_path = %q, want present=%v", c.CertPath, tc.certPath)
			}
			if wantAgent := map[bool]string{true: "Agent"}[tc.certPath]; c.PathAgent != wantAgent {
				t.Errorf("path_agent = %q, want %q", c.PathAgent, wantAgent)
			}
			if (c.ExpiresAt != nil) != tc.hasExpiry || (c.RenewAfter != nil) != tc.hasExpiry {
				t.Errorf("expires_at/renew_after presence wrong: %v %v", c.ExpiresAt, c.RenewAfter)
			}
		})
	}
	if _, ok := certs["off.example.com"]; ok {
		t.Error("a TLS-off domain must not be listed")
	}
	if _, ok := certs["w1.example.com"]; ok {
		t.Error("wildcard consumers must not get their own row")
	}
	if c := certs["app.example.com"]; c.Source != models.CertSourceACME || c.Issuer == "" || c.Staging {
		t.Errorf("app cert source/issuer = %q / %q staging=%v", c.Source, c.Issuer, c.Staging)
	}
	if strings.Contains(fmt.Sprint(certs), "PRIVATE KEY") {
		t.Fatal("listing leaks key material")
	}

	// A recorded failure and an active rate-limit hold change the state.
	if err := srv.db.RecordCertFailure("app.example.com", "tls: obtaining certificate: 403 forbidden", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.UpsertCertBackoff(&db.CertBackoff{Host: "new.example.com", Attempts: 1, NextAttemptAt: time.Now().Add(time.Hour), LastError: "too many certificates"}); err != nil {
		t.Fatal(err)
	}
	certs = listCerts(t, f)
	if c := certs["app.example.com"]; c.State != certStateFailed || c.LastError == "" || c.LastErrorAt == nil {
		t.Errorf("after failure: %+v", c)
	}
	if c := certs["new.example.com"]; c.State != certStateBackoff || c.NextAttemptAt == nil || !strings.Contains(c.LastError, "too many") {
		t.Errorf("after backoff: %+v", c)
	}

	// Success (ClearCertStatus) and an import clear the failure.
	if err := srv.db.ClearCertStatus("app.example.com"); err != nil {
		t.Fatal(err)
	}
	if c := listCerts(t, f)["app.example.com"]; c.State != certStateValid || c.LastError != "" {
		t.Errorf("after clear: %+v", c)
	}

	// Past the grace period a host without a certificate is missing.
	prev := certPendingGrace
	certPendingGrace = 0
	t.Cleanup(func() { certPendingGrace = prev })
	if c := listCerts(t, f)["co.example.com"]; c.State != certStateMissing {
		t.Errorf("cert-less host past the grace period: state %q, want missing", c.State)
	}
}

func TestListCertificates_noACMEEmail(t *testing.T) {
	f, _ := seedCertFixture(t, nil, false)
	c := listCerts(t, f)["new.example.com"]
	if c.State != certStateMissing || !strings.Contains(c.LastError, "ACME not configured") {
		t.Fatalf("without an ACME email a cert-less host is missing with a reason, got %+v", c)
	}
}

func TestGetDomainCertificate(t *testing.T) {
	f, _ := seedCertFixture(t, nil, true)
	tests := []struct {
		name       string
		id         string
		wantStatus int
		wantHost   string
		wantState  string
	}{
		{"own cert", strconv.FormatInt(f.ids["app"], 10), http.StatusOK, "app.example.com", certStateValid},
		{"wildcard consumer", strconv.FormatInt(f.ids["w2"], 10), http.StatusOK, "*.example.com", certStateExpiring},
		{"tls off", strconv.FormatInt(f.ids["off"], 10), http.StatusOK, "off.example.com", certStateNone},
		{"unknown", "999", http.StatusNotFound, "", ""},
		{"bad id", "x", http.StatusBadRequest, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequest(t, f.handler, "GET", "/api/v1/domains/"+tc.id+"/certificate", nil, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantStatus != http.StatusOK {
				return
			}
			var c certificateInfo
			if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
				t.Fatal(err)
			}
			if c.Host != tc.wantHost || c.State != tc.wantState {
				t.Errorf("got host=%q state=%q, want %q %q", c.Host, c.State, tc.wantHost, tc.wantState)
			}
		})
	}
	if w := doRequest(t, f.handler, "GET", "/api/v1/certificates", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated list: %d", w.Code)
	}
}

func TestRenewCertificate(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		noRenewer  bool
		renewErr   error
		backoff    bool
		wantStatus int
		wantRenew  bool
	}{
		{name: "renews", host: "app.example.com", wantStatus: http.StatusOK, wantRenew: true},
		{name: "first issuance", host: "new.example.com", wantStatus: http.StatusOK, wantRenew: true},
		{name: "unknown host", host: "nope.example.com", wantStatus: http.StatusNotFound},
		{name: "rate limited", host: "app.example.com", backoff: true, wantStatus: http.StatusConflict},
		{name: "nothing to do", host: "app.example.com", renewErr: orchtls.ErrNothingToRenew, wantStatus: http.StatusConflict, wantRenew: true},
		{name: "order failed", host: "app.example.com", renewErr: fmt.Errorf("dns 403"), wantStatus: http.StatusBadGateway, wantRenew: true},
		{name: "no renewer", host: "app.example.com", noRenewer: true, wantStatus: http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &renewingIssuer{err: tc.renewErr}
			var ci CertIssuer = issuer
			if tc.noRenewer {
				ci = &lockingIssuer{}
			}
			f, srv := seedCertFixture(t, ci, true)
			if tc.backoff {
				if err := srv.db.UpsertCertBackoff(&db.CertBackoff{Host: tc.host, Attempts: 1, NextAttemptAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			w := doRequest(t, f.handler, "POST", "/api/v1/certificates/renew", map[string]string{"host": tc.host}, f.cookie)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if got := len(issuer.renewed) == 1; got != tc.wantRenew {
				t.Errorf("renewed = %v, want renew=%v", issuer.renewed, tc.wantRenew)
			}
		})
	}
}

func TestReissueStagingCertificates(t *testing.T) {
	done := make(chan string, 4)
	issuer := &renewingIssuer{onRenew: func(h string) { done <- h }}
	f, srv := seedCertFixture(t, issuer, true)
	staging := stagingPEM(t, "app.example.com")
	if err := srv.db.UpsertCertificate(&models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: staging, KeyPEM: "K", ExpiresAt: time.Now().Add(60 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if c := listCerts(t, f)["app.example.com"]; !c.Staging || c.Issuer != "Let's Encrypt" {
		t.Fatalf("staging cert not detected: %+v", c)
	}
	w := doRequest(t, f.handler, "POST", "/api/v1/certificates/reissue-staging", nil, f.cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"count":1`) {
		t.Fatalf("reissue-staging: %d %s", w.Code, w.Body.String())
	}
	select {
	case h := <-done:
		if h != "app.example.com" {
			t.Errorf("re-issued %q", h)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("staging certificate was not re-ordered")
	}
}

// stagingPEM mints a cert whose issuer looks like Let's Encrypt staging.
func stagingPEM(t *testing.T, host string) string {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	ca := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "(STAGING) Counterfeit Cashew R10", Organization: []string{"(STAGING) Let's Encrypt"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, &leaf, &ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A staging certificate is what the operator asked for while the instance
// orders from a staging CA; once the directory is production (or the default)
// it is a leftover browsers warn about.
func TestListCertificates_stagingLeftover(t *testing.T) {
	tests := []struct {
		name      string
		directory string
		want      bool
	}{
		{name: "default directory is production", directory: "", want: true},
		{name: "production directory", directory: "https://acme-v02.api.letsencrypt.org/directory", want: true},
		{name: "staging directory", directory: "https://acme-staging-v02.api.letsencrypt.org/directory", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := seedCertFixture(t, &renewingIssuer{}, true)
			if err := srv.db.SetSetting("acme_directory", tc.directory); err != nil {
				t.Fatal(err)
			}
			staging := stagingPEM(t, "app.example.com")
			if err := srv.db.UpsertCertificate(&models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: staging, KeyPEM: "K", ExpiresAt: time.Now().Add(60 * 24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
			c := listCerts(t, f)["app.example.com"]
			if !c.Staging || c.StagingLeftover != tc.want {
				t.Errorf("staging=%v staging_leftover=%v, want leftover=%v", c.Staging, c.StagingLeftover, tc.want)
			}
		})
	}
}

// Audit details carry full timestamps so a reader east or west of Greenwich
// sees the same day the certificate views show.
func TestAuditTime(t *testing.T) {
	at := time.Date(2027, 1, 8, 23, 34, 0, 0, time.FixedZone("CET", 3600))
	if got, want := auditTime(at), "2027-01-08T22:34:00Z"; got != want {
		t.Errorf("auditTime = %q, want %q", got, want)
	}
}
