package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// Certificate states as the certificate views report them (F4).
const (
	certStateValid    = "valid"
	certStateExpiring = "expiring"
	certStateExpired  = "expired"
	certStateFailed   = "failed"
	certStateBackoff  = "backoff"
	certStatePending  = "pending"
	certStateMissing  = "missing"
	certStateNone     = "none"
)

// certExpiringWindow is how close to expiry a certificate counts as expiring.
// Renewal starts at 30 days, so a certificate this close has failed to renew
// for more than two weeks.
const certExpiringWindow = 14 * 24 * time.Hour

// certPendingGrace is how long a new domain's missing certificate counts as
// "on its way" rather than missing: the on-create order normally finishes
// within a minute or two. A var so tests can end the grace.
var certPendingGrace = 10 * time.Minute

// certRenewWait is how long a Renew now request waits for the order before it
// answers "still running"; dry-run and most real orders finish well within it.
const certRenewWait = 20 * time.Second

// defaultAgentCertDir is where the proxy of a default install loads pushed
// certificates from. It stands in for agents that do not report their own
// directory (models.Agent.CertDir), which older agents never do.
const defaultAgentCertDir = "/var/lib/nurproxy-agent/certs"

// agentCertDir is the directory agent's proxy loads pushed certificates from:
// what the agent reported, else defaultAgentCertDir. agent may be nil.
func agentCertDir(agent *models.Agent) string {
	if agent != nil && agent.CertDir != "" {
		return agent.CertDir
	}
	return defaultAgentCertDir
}

// certificateInfo is one certificate host as the certificate views show it.
type certificateInfo struct {
	Host       string   `json:"host"`
	DomainIDs  []int64  `json:"domain_ids"`
	Domains    []string `json:"domains"`
	Names      []string `json:"names"`
	IsWildcard bool     `json:"is_wildcard"`
	Source     string   `json:"source"`
	Issuer     string   `json:"issuer"`
	Staging    bool     `json:"staging"`
	SelfSigned bool     `json:"self_signed"`
	Trusted    bool     `json:"trusted"`
	// StagingLeftover: a staging certificate still served although the
	// instance orders from a production CA now. Browsers warn for it and
	// nothing replaces it before its renewal, so the views count it as a problem.
	StagingLeftover bool `json:"staging_leftover,omitempty"`
	// KeepImported: the operator keeps this uploaded or adopted certificate,
	// so central renewal never replaces it (RenewAfter is then omitted).
	KeepImported  bool       `json:"keep_imported,omitempty"`
	IssuedAt      *time.Time `json:"issued_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RenewAfter    *time.Time `json:"renew_after,omitempty"`
	State         string     `json:"state"`
	LastError     string     `json:"last_error,omitempty"`
	LastErrorAt   *time.Time `json:"last_error_at,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	SharedWith    int        `json:"shared_with,omitempty"`
	CertPath      string     `json:"cert_path,omitempty"`
	KeyPath       string     `json:"key_path,omitempty"`
	// PathAgent names the agent the cert-only paths are on.
	PathAgent         string     `json:"path_agent,omitempty"`
	AdoptedFrom       string     `json:"adopted_from,omitempty"`
	AdoptionHoldUntil *time.Time `json:"adoption_hold_until,omitempty"`
}

// certRenewer is implemented by the TLS renewer: it orders a certificate for a
// host now, regardless of the renew window.
type certRenewer interface {
	RenewNow(ctx context.Context, host string) error
}

// certSnapshot is everything the certificate views are built from, read once
// per request.
type certSnapshot struct {
	now       time.Time
	zoneNames map[string]string
	domains   []models.Domain
	certs     []models.Certificate
	backoffs  map[string]db.CertBackoff
	statuses  map[string]db.CertStatus
	kept      map[string]bool
	acmeEmail bool
	// stagingCA: the configured ACME directory is a CA's test environment,
	// so staging certificates are what the operator asked for.
	stagingCA bool
}

// isStagingDirectory reports whether an ACME directory URL is a CA's test
// environment (Let's Encrypt staging and the like). Empty means the default,
// Let's Encrypt production.
func isStagingDirectory(directory string) bool {
	return strings.Contains(strings.ToLower(directory), "staging")
}

func (s *Server) loadCertSnapshot() (*certSnapshot, error) {
	zones, err := s.db.ListZones()
	if err != nil {
		return nil, fmt.Errorf("listing zones: %w", err)
	}
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, fmt.Errorf("listing domains: %w", err)
	}
	certs, err := s.db.ListCertificateMeta()
	if err != nil {
		return nil, err
	}
	backoffs, err := s.db.ListCertBackoffs()
	if err != nil {
		return nil, err
	}
	statuses, err := s.db.ListCertStatus()
	if err != nil {
		return nil, err
	}
	kept, err := s.db.KeptImportedHosts()
	if err != nil {
		return nil, err
	}
	email, _ := s.db.GetSetting("acme_email")
	directory, _ := s.db.GetSetting("acme_directory")
	snap := &certSnapshot{
		now:       time.Now().UTC(),
		zoneNames: make(map[string]string, len(zones)),
		domains:   domains,
		certs:     certs,
		backoffs:  backoffs,
		statuses:  statuses,
		kept:      kept,
		// The dry-run ACME client issues without a contact email.
		acmeEmail: strings.TrimSpace(email) != "" || s.acmeDryRun,
		stagingCA: isStagingDirectory(directory),
	}
	for _, z := range zones {
		snap.zoneNames[z.ID] = z.Name
	}
	return snap, nil
}

// certHostFor returns the certificate host that serves dom and its FQDN, or
// "" when the domain gets no certificate from NurProxy (TLS off, self-ACME,
// being deleted, zone unknown).
func (snap *certSnapshot) certHostFor(dom *models.Domain) (host, fqdn string) {
	zoneName, ok := snap.zoneNames[dom.ZoneID]
	if !ok || dom.Status == models.DomainStatusDeleting {
		return "", ""
	}
	fqdn = dom.FQDN(zoneName)
	if caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
		return "", fqdn
	}
	if wild := caddygen.WildcardCertHost(*dom, zoneName); wild != "" {
		return wild, fqdn
	}
	return fqdn, fqdn
}

// build returns one entry per certificate host: every stored certificate,
// plus a missing/pending entry for each central-TLS host without one.
func (s *Server) buildCertificates(snap *certSnapshot) []certificateInfo {
	type consumer struct {
		dom  *models.Domain
		fqdn string
	}
	consumers := map[string][]consumer{}
	for i := range snap.domains {
		dom := &snap.domains[i]
		host, fqdn := snap.certHostFor(dom)
		if host == "" {
			continue
		}
		consumers[host] = append(consumers[host], consumer{dom, fqdn})
	}

	fill := func(info *certificateInfo) {
		for _, c := range consumers[info.Host] {
			info.DomainIDs = append(info.DomainIDs, c.dom.ID)
			info.Domains = append(info.Domains, c.fqdn)
		}
		if strings.HasPrefix(info.Host, "*.") && len(info.DomainIDs) > 1 {
			info.SharedWith = len(info.DomainIDs)
		}
		if st, ok := snap.statuses[info.Host]; ok {
			info.LastError = st.LastError
			if !st.LastErrorAt.IsZero() {
				at := st.LastErrorAt
				info.LastErrorAt = &at
			}
			info.AdoptedFrom = st.AdoptedFrom
		}
		if b, ok := snap.backoffs[info.Host]; ok && b.NextAttemptAt.After(snap.now) {
			next := b.NextAttemptAt
			info.NextAttemptAt = &next
			if info.LastError == "" {
				info.LastError = "tls: ACME rate limited: " + b.LastError
			}
		}
	}

	out := make([]certificateInfo, 0, len(snap.certs)+len(consumers))
	for i := range snap.certs {
		c := &snap.certs[i]
		info := certificateInfo{
			Host:       c.Host,
			DomainIDs:  []int64{},
			Domains:    []string{},
			Names:      c.Names,
			IsWildcard: c.IsWildcard,
			Source:     c.Source,
		}
		if info.Source == "" {
			info.Source = models.CertSourceACME
		}
		iss := tls.IssuerOf([]byte(c.CertPEM))
		info.Issuer, info.Staging = iss.Name, iss.Staging
		info.SelfSigned, info.Trusted = iss.SelfSigned, iss.Trusted()
		info.StagingLeftover = iss.Staging && !snap.stagingCA
		info.KeepImported = c.Source == models.CertSourceImported && snap.kept[c.Host]
		if iss.DryRun && info.Source == models.CertSourceACME {
			info.Source = "dryrun"
		}
		if !c.IssuedAt.IsZero() {
			issued := c.IssuedAt
			info.IssuedAt = &issued
		}
		fill(&info)
		if info.Source == models.CertSourceImported && info.AdoptedFrom != "" {
			info.Source = "adopted"
		}
		// A kept certificate is never renewed, so it warns from the moment
		// renewal would have replaced it rather than two weeks before expiry.
		expiringWindow := certExpiringWindow
		if !c.ExpiresAt.IsZero() {
			exp := c.ExpiresAt
			info.ExpiresAt = &exp
			if info.KeepImported {
				expiringWindow = tls.DefaultRenewWindow
			} else {
				renew := exp.Add(-tls.DefaultRenewWindow)
				info.RenewAfter = &renew
			}
		}
		switch {
		case info.ExpiresAt != nil && !info.ExpiresAt.After(snap.now):
			info.State = certStateExpired
		case info.NextAttemptAt != nil:
			info.State = certStateBackoff
		case info.LastError != "":
			info.State = certStateFailed
		case info.ExpiresAt != nil && info.ExpiresAt.Sub(snap.now) < expiringWindow:
			info.State = certStateExpiring
		default:
			info.State = certStateValid
		}
		delete(consumers, c.Host)
		out = append(out, info)
	}

	for host, cs := range consumers {
		info := certificateInfo{
			Host:       host,
			DomainIDs:  []int64{},
			Domains:    []string{},
			Names:      []string{host},
			IsWildcard: strings.HasPrefix(host, "*."),
			Source:     "",
		}
		fill(&info)
		var newest time.Time
		var holdUntil time.Time
		for _, c := range cs {
			if c.dom.CreatedAt.After(newest) {
				newest = c.dom.CreatedAt
			}
			if until, _, _, held := s.db.CertAdoptionHold(c.dom, host, snap.now); held {
				holdUntil = until
			}
		}
		switch {
		case info.NextAttemptAt != nil:
			info.State = certStateBackoff
		case info.LastError != "":
			info.State = certStateFailed
		case !holdUntil.IsZero():
			info.State = certStatePending
			info.AdoptionHoldUntil = &holdUntil
		case !snap.acmeEmail:
			info.State = certStateMissing
			info.LastError = tls.ErrACMENotConfigured.Error()
		case snap.now.Sub(newest) < certPendingGrace:
			info.State = certStatePending
		default:
			info.State = certStateMissing
		}
		out = append(out, info)
	}

	// Cert-only domains point their own proxy config at the installed bundle.
	for i := range out {
		for _, id := range out[i].DomainIDs {
			if dom := snap.domain(id); dom != nil && dom.CertOnly {
				agent := s.servingAgent(dom.ServerID)
				dir, base := agentCertDir(agent), agentCertBase(out[i].Host)
				out[i].CertPath = dir + "/" + base + ".crt"
				out[i].KeyPath = dir + "/" + base + ".key.plain"
				out[i].PathAgent = agentDisplayName(agent)
				break
			}
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// servingAgent is the agent behind serverID, or nil when either is gone.
func (s *Server) servingAgent(serverID string) *models.Agent {
	srv, err := s.db.GetServer(serverID)
	if err != nil {
		return nil
	}
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil {
		return nil
	}
	return agent
}

// agentDisplayName is agent's name, else its FQDN; "" for nil.
func agentDisplayName(agent *models.Agent) string {
	switch {
	case agent == nil:
		return ""
	case agent.Name != "":
		return agent.Name
	default:
		return agent.FQDN
	}
}

// agentCertBase is the file name base the agent's cert store uses for host
// (certstore.SanitizeHost); kept here so the orchestrator does not import
// agent code.
func agentCertBase(host string) string {
	h := strings.TrimSpace(host)
	h = strings.ReplaceAll(h, "*.", "_wildcard.")
	h = strings.ReplaceAll(h, "/", "_")
	h = strings.ReplaceAll(h, "\\", "_")
	h = strings.ReplaceAll(h, "..", "_")
	return h
}

func (snap *certSnapshot) domain(id int64) *models.Domain {
	for i := range snap.domains {
		if snap.domains[i].ID == id {
			return &snap.domains[i]
		}
	}
	return nil
}

// GET /api/v1/certificates lists every certificate host with its state,
// expiry, issuer, source and the last failure (F4).
func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	snap, err := s.loadCertSnapshot()
	if err != nil {
		log.Printf("api: listing certificates: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to list certificates")
		return
	}
	writeJSON(w, http.StatusOK, s.buildCertificates(snap))
}

// POST /api/v1/certificates/renew   body {"host": "..."}
//
// Orders a certificate for host now, inside or outside the renew window. A
// host without a certificate gets its first issuance (any adoption hold is
// ended). The answer waits up to certRenewWait; a slower order keeps running
// and done=false says so.
func (s *Server) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
		// ReplaceImported confirms that an uploaded or adopted certificate may
		// be replaced by an ACME one; without it such a request is refused.
		ReplaceImported bool `json:"replace_imported"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	host := strings.TrimSpace(strings.ToLower(req.Host))
	renewer, ok := s.issuer.(certRenewer)
	if !ok || s.issuer == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate issuance is not running")
		return
	}
	snap, err := s.loadCertSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read certificates")
		return
	}
	var target *certificateInfo
	infos := s.buildCertificates(snap)
	for i := range infos {
		if infos[i].Host == host {
			target = &infos[i]
		}
	}
	if target == nil || len(target.DomainIDs) == 0 {
		writeError(w, http.StatusNotFound, "no domain uses a certificate for "+host)
		return
	}
	if target.NextAttemptAt != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":           "rate limited by the certificate authority; next attempt " + target.NextAttemptAt.Format(time.RFC3339),
			"next_attempt_at": target.NextAttemptAt,
		})
		return
	}
	imported := target.Source == models.CertSourceImported || target.Source == "adopted"
	if imported && !req.ReplaceImported {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "the certificate for " + host + " was uploaded or adopted; renewing replaces it with a Let's Encrypt certificate. Send replace_imported to confirm",
			"code":  "imported",
		})
		return
	}
	releasedKeep := false
	if imported && target.KeepImported {
		// Replacing on purpose ends "keep"; the renewal pass skips kept hosts.
		if err := s.db.SetCertKeepImported(host, false); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to release the uploaded certificate")
			return
		}
		releasedKeep = true
	}
	// The operator asked for a certificate now: an adoption hold must not
	// swallow the request.
	if target.AdoptionHoldUntil != nil {
		for _, id := range target.DomainIDs {
			if err := s.db.SkipCertAdoption(id); err != nil {
				log.Printf("api: ending adoption hold for domain %d: %v", id, err)
			}
		}
	}
	detail := fmt.Sprintf("renew now for %s", strings.Join(target.Domains, ", "))
	if imported {
		detail += "; replacing the uploaded certificate"
	}
	s.audit(r, "certificate", host, "cert_renew_requested", detail)

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := renewer.RenewNow(ctx, host)
		if releasedKeep && errors.Is(err, tls.ErrNothingToRenew) {
			// No order was placed (no ACME account, a hold), so nothing replaced
			// the uploaded certificate: it stays kept. Otherwise a renewal pass
			// much later would replace a certificate the operator meant to keep.
			if kErr := s.db.SetCertKeepImported(host, true); kErr != nil {
				log.Printf("api: restoring keep on the uploaded certificate for %s: %v", host, kErr)
			}
		}
		done <- err
	}()
	timer := time.NewTimer(certRenewWait)
	defer timer.Stop()
	select {
	case err := <-done:
		if errors.Is(err, tls.ErrNothingToRenew) {
			writeError(w, http.StatusConflict, "nothing to renew for "+host+" right now")
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "host": host})
			return
		}
		resp := map[string]any{"done": true, "message": "certificate renewed", "host": host}
		if snap, err := s.loadCertSnapshot(); err == nil {
			for _, info := range s.buildCertificates(snap) {
				if info.Host == host {
					resp["certificate"] = info
				}
			}
		}
		writeJSON(w, http.StatusOK, resp)
	case <-timer.C:
		writeJSON(w, http.StatusAccepted, map[string]any{"done": false, "message": "renewal still running", "host": host})
	}
}

// POST /api/v1/certificates/reissue-staging
//
// Re-orders every certificate issued by a staging CA, typically right after
// switching from Let's Encrypt staging to production. The orders run in the
// background one after the other; the answer is how many were started.
func (s *Server) handleReissueStagingCertificates(w http.ResponseWriter, r *http.Request) {
	renewer, ok := s.issuer.(certRenewer)
	if !ok || s.issuer == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate issuance is not running")
		return
	}
	snap, err := s.loadCertSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read certificates")
		return
	}
	var hosts []string
	for _, info := range s.buildCertificates(snap) {
		if info.Staging && len(info.DomainIDs) > 0 {
			hosts = append(hosts, info.Host)
		}
	}
	if len(hosts) > 0 {
		s.audit(r, "certificate", "", "cert_reissue_staging", fmt.Sprintf("re-ordering %d staging certificate(s): %s", len(hosts), strings.Join(hosts, ", ")))
		go func() {
			for _, host := range hosts {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				if err := renewer.RenewNow(ctx, host); err != nil {
					log.Printf("tls: re-issuing staging certificate for %s failed: %v", host, err)
				}
				cancel()
			}
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(hosts)})
}
