package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/dnsname"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// GET /api/v1/domains — supports ?agent_id=&server_id=&status= filters.
func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	filter := db.DomainFilter{
		AgentID:  r.URL.Query().Get("agent_id"),
		ServerID: r.URL.Query().Get("server_id"),
		Status:   r.URL.Query().Get("status"),
	}

	domains, err := s.db.ListDomains(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	if domains == nil {
		domains = []models.Domain{}
	}
	s.fillFailover(domains)
	s.fillManualArtifacts(domains)
	s.fillConfirmedSync(domains)
	s.fillErrorPages(domains)
	writeJSON(w, http.StatusOK, redactDomains(domains))
}

// fillConfirmedSync moves an active domain's last_synced up to when its agent
// last confirmed it runs its desired state. Such an agent is no longer pushed
// (and so no longer ACKs) while nothing changes; its heartbeat confirms it
// instead, and that is not written to the database.
func (s *Server) fillConfirmedSync(doms []models.Domain) {
	t, ok := s.pusher.(routeSyncTracker)
	if !ok || len(doms) == 0 {
		return
	}
	agents, err := s.db.ServerAgentIDs()
	if err != nil {
		log.Printf("domains: cannot map servers to agents: %v", err)
		return
	}
	confirmed := map[string]time.Time{}
	for i := range doms {
		d := &doms[i]
		if d.Status != models.DomainStatusActive || d.LastSynced == nil {
			continue
		}
		agentID := agents[d.ServerID]
		at, seen := confirmed[agentID]
		if !seen {
			at = t.RoutesConfirmedAt(agentID)
			confirmed[agentID] = at
		}
		if at.After(*d.LastSynced) {
			v := at.UTC()
			d.LastSynced = &v
		}
	}
}

// fillManualArtifacts marks domains whose config artifact is pinned manual, so
// the list shows the same "manual" answer as GET /domains/{id}/config.
func (s *Server) fillManualArtifacts(doms []models.Domain) {
	if len(doms) == 0 {
		return
	}
	arts, err := s.db.ListConfigArtifacts(db.ConfigArtifactFilter{Source: models.ArtifactSourceManual})
	if err != nil {
		log.Printf("domains: cannot read manual artifacts: %v", err)
		return
	}
	pinned := make(map[string]bool, len(arts))
	for _, a := range arts {
		pinned[a.ID] = true
	}
	for i := range doms {
		doms[i].ManualArtifact = pinned[artifactIDForDomainID(doms[i].ID)]
	}
}

// validateProxyOptions checks the proxy settings that renderers interpolate
// into native configs (headers, body size, path rules, IP lists, basic auth)
// with the same rules the agent's helper applies, so a value the helper would
// refuse is rejected when it is saved.
func validateProxyOptions(dom models.Domain) error {
	return caddygen.ConfigFromDomain(dom, "", "", nil).ValidateOptions()
}

// Limits for the access settings of a domain. Timeouts beyond a day and rate
// limits beyond what one proxy can serve are typos, not configurations.
const (
	maxIPListEntries     = 512
	maxTimeoutSeconds    = 86400
	maxRateLimit         = 100000
	maxBasicAuthUsername = 128
	// bcrypt only reads the first 72 bytes of a password; a longer one would
	// be cut silently, so it is refused instead.
	maxBasicAuthPassword = 72
	// basicAuthHashCost is lower than the admin password's cost because the
	// proxy checks the hash on every request that carries credentials.
	basicAuthHashCost = bcrypt.DefaultCost
)

// bcryptHashRe recognizes a value that already is a bcrypt hash, which API
// clients written against the older contract (password = bcrypt hash) send.
var bcryptHashRe = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$`)

// headerNameRe matches the header names every renderer accepts.
var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// fieldError is a 400 that names the proxy_config field it is about, so the
// dashboard can show the message next to that field.
type fieldError struct {
	Field   string
	Message string
}

func (e *fieldError) Error() string { return e.Message }

// writeBadRequest writes a 400 and adds "field" when err is a fieldError.
func writeBadRequest(w http.ResponseWriter, err error) {
	var fe *fieldError
	if errors.As(err, &fe) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fe.Message, "field": fe.Field})
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// prepareAccess normalizes and checks the access settings of a proxy config
// before it is stored: IP lists are trimmed and must hold IPs or CIDR ranges,
// header names, timeouts and the rate limit must be in range, and a plaintext
// basic-auth password is replaced by its bcrypt hash. stored is the basic auth
// the domain had before the request; a request without a password keeps its
// hash. Header values and the rest are left to validateProxyOptions.
func prepareAccess(pc *models.ProxyConfig, stored *models.BasicAuthConfig) error {
	for _, l := range []struct {
		field, label string
		list         *[]string
	}{{"ip_allowlist", "IP allowlist", &pc.IPAllowlist}, {"ip_blocklist", "IP blocklist", &pc.IPBlocklist}} {
		var clean []string
		for _, entry := range *l.list {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if net.ParseIP(entry) == nil {
				if _, _, err := net.ParseCIDR(entry); err != nil {
					return &fieldError{l.field, fmt.Sprintf("%s: %q is not an IP address or CIDR range like 192.168.1.0/24", l.label, entry)}
				}
			}
			clean = append(clean, entry)
		}
		if len(clean) > maxIPListEntries {
			return &fieldError{l.field, fmt.Sprintf("%s: at most %d entries", l.label, maxIPListEntries)}
		}
		*l.list = clean
	}
	for _, h := range []struct {
		field, label string
		headers      map[string]string
	}{{"custom_response_headers", "Response header", pc.CustomResponseHeaders}, {"custom_request_headers", "Request header", pc.CustomRequestHeaders}} {
		for name := range h.headers {
			if !headerNameRe.MatchString(name) {
				return &fieldError{h.field, fmt.Sprintf("%s name %q may only contain letters, digits, '-' and '_'", h.label, name)}
			}
		}
	}
	if math.IsNaN(pc.RateLimit) || pc.RateLimit < 0 || pc.RateLimit > maxRateLimit {
		return &fieldError{"rate_limit", fmt.Sprintf("Rate limit must be between 0 (off) and %d requests per second", maxRateLimit)}
	}
	for _, t := range []struct {
		field, label string
		value        int
	}{{"timeout_read", "Read timeout", pc.TimeoutRead}, {"timeout_write", "Write timeout", pc.TimeoutWrite}, {"timeout_idle", "Idle timeout", pc.TimeoutIdle}} {
		if t.value < 0 || t.value > maxTimeoutSeconds {
			return &fieldError{t.field, fmt.Sprintf("%s must be between 0 (proxy default) and %d seconds", t.label, maxTimeoutSeconds)}
		}
	}
	return prepareBasicAuth(pc, stored)
}

func prepareBasicAuth(pc *models.ProxyConfig, stored *models.BasicAuthConfig) error {
	ba := pc.BasicAuth
	if ba == nil {
		return nil
	}
	// password_set is a response-only marker; never store a client's echo.
	ba.PasswordSet = false
	ba.Username = strings.TrimSpace(ba.Username)
	switch {
	case ba.Username == "":
		return &fieldError{"basic_auth.username", "Basic auth needs a username"}
	case len(ba.Username) > maxBasicAuthUsername:
		return &fieldError{"basic_auth.username", fmt.Sprintf("Basic auth username is longer than %d characters", maxBasicAuthUsername)}
	case strings.Contains(ba.Username, ":") || strings.IndexFunc(ba.Username, unicode.IsControl) >= 0:
		return &fieldError{"basic_auth.username", "Basic auth username must not contain ':' or control characters"}
	}
	keep := stored != nil && stored.Password != ""
	switch {
	case ba.Password == "" && keep:
		ba.Password = stored.Password
	case ba.Password == "":
		return &fieldError{"basic_auth.password", "Basic auth needs a password"}
	case keep && ba.Password == stored.Password, bcryptHashRe.MatchString(ba.Password):
		// Already a hash: the stored one carried over by the merge, or one
		// an API client hashed itself.
	case len(ba.Password) > maxBasicAuthPassword:
		return &fieldError{"basic_auth.password", fmt.Sprintf("Basic auth password is longer than %d bytes", maxBasicAuthPassword)}
	default:
		hash, err := bcrypt.GenerateFromPassword([]byte(ba.Password), basicAuthHashCost)
		if err != nil {
			return &fieldError{"basic_auth.password", "Basic auth password cannot be hashed: " + err.Error()}
		}
		ba.Password = string(hash)
	}
	return nil
}

// redactDomain returns the domain as API responses show it; see
// models.Domain.Redacted.
func redactDomain(d models.Domain) models.Domain {
	return d.Redacted()
}

func redactDomains(doms []models.Domain) []models.Domain {
	out := make([]models.Domain, len(doms))
	for i, d := range doms {
		out[i] = redactDomain(d)
	}
	return out
}

// POST /api/v1/domains
func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subdomain   string              `json:"subdomain"`
		ZoneID      string              `json:"zone_id"`
		ServerID    string              `json:"server_id"`
		Port        int                 `json:"port"`
		WebSocket   bool                `json:"websocket"`
		ForceHTTPS  bool                `json:"force_https"`
		SSLMode     models.SSLMode      `json:"ssl_mode"`
		ProxyConfig *models.ProxyConfig `json:"proxy_config"`
		// AccessLog / ErrorLogLevel set the matching proxy_config fields
		// without sending the whole proxy_config.
		AccessLog     *string `json:"access_log"`
		ErrorLogLevel *string `json:"error_log_level"`
		// CertOnly issues + renews a cert for this host and installs it on the
		// agent without serving a vhost (§7). No upstream/port is needed.
		CertOnly bool `json:"cert_only"`
		// Proxied is the Cloudflare orange-cloud setting (#126): omitted/null
		// keeps whatever the live record has, true/false is enforced.
		Proxied *bool `json:"proxied"`
		// TLSWildcard sets proxy_config.tls_wildcard without sending the
		// whole proxy_config.
		TLSWildcard *bool `json:"tls_wildcard"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Subdomain == "" || req.ZoneID == "" || req.ServerID == "" {
		writeError(w, http.StatusBadRequest, "subdomain, zone_id, and server_id are required")
		return
	}
	if err := dnsname.ValidateSubdomainOrApex(req.Subdomain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A cert-only domain proxies nothing, so no port is required. A served domain
	// needs a valid upstream port.
	if !req.CertOnly && (req.Port <= 0 || req.Port > 65535) {
		writeError(w, http.StatusBadRequest, "port must be between 1 and 65535")
		return
	}

	// Validate zone exists
	if _, err := s.db.GetZone(req.ZoneID); err != nil {
		writeError(w, http.StatusBadRequest, "zone not found")
		return
	}

	// Validate server exists
	if _, err := s.db.GetServer(req.ServerID); err != nil {
		writeError(w, http.StatusBadRequest, "server not found")
		return
	}

	if err := s.db.ValidateDomainProxied(req.ZoneID, req.CertOnly, req.Proxied); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.db.ValidateDomainApex(req.ZoneID, req.Subdomain, req.ServerID, req.CertOnly); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Check subdomain uniqueness within zone
	existing, _ := s.db.ListDomains(db.DomainFilter{})
	for _, d := range existing {
		if d.Subdomain == req.Subdomain && d.ZoneID == req.ZoneID {
			writeError(w, http.StatusConflict, "subdomain already exists for this zone")
			return
		}
	}

	sslMode := req.SSLMode
	if sslMode == "" {
		sslMode = models.SSLModeAuto
	}

	dom := &models.Domain{
		Subdomain:  req.Subdomain,
		ZoneID:     req.ZoneID,
		ServerID:   req.ServerID,
		Port:       req.Port,
		WebSocket:  req.WebSocket,
		ForceHTTPS: req.ForceHTTPS,
		SSLMode:    sslMode,
		CertOnly:   req.CertOnly,
		Proxied:    req.Proxied,
		Status:     models.DomainStatusPending,
	}

	if req.ProxyConfig != nil {
		dom.ProxyConfig = *req.ProxyConfig
		if err := prepareAccess(&dom.ProxyConfig, nil); err != nil {
			writeBadRequest(w, err)
			return
		}
		if err := validateProxyOptions(*dom); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	applyLoggingPatch(&dom.ProxyConfig, req.AccessLog, req.ErrorLogLevel)
	if err := s.db.CheckDomainBackendOptions(dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.TLSWildcard != nil {
		dom.ProxyConfig.TLSWildcard = *req.TLSWildcard
	}
	if err := caddygen.ValidateTLSWildcard(*dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.db.CheckDomainRoutes(dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A domain on a tunnel edge must be in a zone the tunnel can route.
	tunnelWarnings, ok := s.checkDomainForTunnel(w, r, dom, true)
	if !ok {
		return
	}

	if err := s.db.CreateDomain(dom); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create domain")
		return
	}

	s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "create", dom.Subdomain)
	if dom.ProxyConfig.TLSWildcard {
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "tls_wildcard_set", dom.Subdomain+": on; "+tls.WildcardSharedKeyWarning)
	}
	if err := s.db.ClaimDomainRoute(dom); err != nil {
		log.Printf("create: cannot drop colliding route tombstones for domain %d: %v", dom.ID, err)
	}
	s.triggerAgentPush(dom.ServerID)
	s.triggerCertIssuance(dom)
	s.triggerTunnelRoutes(dom.ServerID)
	if !dom.CertOnly {
		s.triggerDNSReconcile(dom.ID)
	}

	if tunnelWarnings != nil {
		writeJSON(w, http.StatusCreated, domainTunnelResponse{Domain: redactDomain(*dom), Warnings: tunnelWarnings})
		return
	}
	writeJSON(w, http.StatusCreated, redactDomain(*dom))
}

// triggerCertIssuance kicks central TLS first-issuance for a freshly created
// domain so HTTPS comes up promptly instead of waiting for the next renewal scan
// (§7). It runs in the background (DNS-01 is slow) and is best-effort: a domain
// that wants no central cert (self-acme / off) is skipped here, and the periodic
// scan is the backstop if the async attempt fails. A no-op when no issuer is
// wired (tests / headless without ACME) or the domain's zone can't be resolved.
// A wildcard domain asks for its zone's shared "*.<zone>" cert, which the
// issuer's per-host lock and on-file check issue only once per zone.
func (s *Server) triggerCertIssuance(dom *models.Domain) {
	if s.issuer == nil || dom == nil {
		return
	}
	if caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
		return // self-acme / off: no central cert to issue
	}
	zone, err := s.db.GetZone(dom.ZoneID)
	if err != nil {
		return
	}
	host := dom.FQDN(zone.Name)
	if wildHost := caddygen.WildcardCertHost(*dom, zone.Name); wildHost != "" {
		host = wildHost
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := s.issuer.EnsureCertForHost(ctx, host); err != nil {
			log.Printf("tls: on-create issuance for %s failed (renewal scan will retry): %v", host, err)
		}
	}()
}

// dnsReconciler is implemented by the reconciler wired in as DNS takeover: it
// runs the domain DNS phases for one domain on demand.
type dnsReconciler interface {
	ReconcileDomainDNSNow(domainID int64)
}

// triggerDNSReconcile runs a DNS pass for the domain in the background after a
// create, rename or zone move, so the name gets its record (and an old one its
// cleanup) right away instead of up to a reconcile interval later, while the
// agent already serves the vhost. Best-effort: while another DNS pass holds
// the lock it retries for a few seconds, and the periodic cycle is the
// backstop.
func (s *Server) triggerDNSReconcile(domainID int64) {
	rec, ok := s.takeover.(dnsReconciler)
	if !ok {
		return
	}
	go rec.ReconcileDomainDNSNow(domainID)
}

// domainTeardowner is implemented by the reconciler wired in as DNS takeover:
// it tears one domain marked for deletion down on demand.
type domainTeardowner interface {
	TeardownDomainNow(domainID int64)
}

// triggerDomainTeardown tears a deleted domain down in the background, so its
// DNS record and row go within seconds instead of up to a reconcile interval
// later. Best-effort: the periodic cycle is the backstop.
func (s *Server) triggerDomainTeardown(domainID int64) {
	rec, ok := s.takeover.(domainTeardowner)
	if !ok {
		return
	}
	go rec.TeardownDomainNow(domainID)
}

// GET /api/v1/domains/{id}
func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	one := []models.Domain{*dom}
	s.fillFailover(one)
	s.fillConfirmedSync(one)
	s.fillErrorPages(one)

	writeJSON(w, http.StatusOK, redactDomain(one[0]))
}

// refuseDeletingDomain answers 409 and returns true when dom is being
// deleted: its teardown is final, no change may bring it back.
func refuseDeletingDomain(w http.ResponseWriter, dom *models.Domain) bool {
	if dom.Status != models.DomainStatusDeleting {
		return false
	}
	writeError(w, http.StatusConflict, "domain is being deleted")
	return true
}

// writeDomainUpdateError answers a failed db.UpdateDomain: 409 when the
// domain was deleted since it was read, else 500 with msg.
func writeDomainUpdateError(w http.ResponseWriter, err error, msg string) {
	if errors.Is(err, db.ErrDomainDeleting) {
		writeError(w, http.StatusConflict, "domain is being deleted")
		return
	}
	writeError(w, http.StatusInternalServerError, msg)
}

// PUT /api/v1/domains/{id}
func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if refuseDeletingDomain(w, dom) {
		return
	}
	// Snapshot the stored domain before any requested field is applied: a move
	// must tombstone the OLD host on the OLD agent even when the same request
	// also renames the domain.
	before := *dom

	var req struct {
		Subdomain   *string         `json:"subdomain"`
		ZoneID      *string         `json:"zone_id"`
		ServerID    *string         `json:"server_id"`
		Port        *int            `json:"port"`
		WebSocket   *bool           `json:"websocket"`
		ForceHTTPS  *bool           `json:"force_https"`
		SSLMode     *models.SSLMode `json:"ssl_mode"`
		ProxyConfig json.RawMessage `json:"proxy_config"`
		// Proxied: absent leaves the setting alone, null clears it back to
		// "keep existing", true/false sets it (#126).
		Proxied models.OptionalBool `json:"proxied"`
		// AccessLog / ErrorLogLevel are shortcuts for the matching
		// proxy_config keys, applied after proxy_config.
		AccessLog     *string `json:"access_log"`
		ErrorLogLevel *string `json:"error_log_level"`
		// TLSWildcard is the shortcut for proxy_config.tls_wildcard.
		TLSWildcard *bool `json:"tls_wildcard"`
		// BasicAuthFrom names another domain whose stored password a
		// proxy_config.basic_auth without a password takes over ("copy access
		// from domain"). The hash never leaves the server.
		BasicAuthFrom *int64 `json:"basic_auth_from"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Everything except the DNS proxied flag ends up in the rendered route.
	proxyTouched := req.Subdomain != nil || req.ZoneID != nil || req.ServerID != nil ||
		req.Port != nil || req.WebSocket != nil || req.ForceHTTPS != nil || req.SSLMode != nil ||
		(len(req.ProxyConfig) > 0 && !isJSONNull(req.ProxyConfig)) ||
		req.AccessLog != nil || req.ErrorLogLevel != nil || req.TLSWildcard != nil

	if req.Subdomain != nil {
		if err := dnsname.ValidateSubdomainOrApex(*req.Subdomain); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		dom.Subdomain = *req.Subdomain
	}
	if req.ZoneID != nil {
		if _, err := s.db.GetZone(*req.ZoneID); err != nil {
			writeError(w, http.StatusBadRequest, "zone not found")
			return
		}
		dom.ZoneID = *req.ZoneID
	}
	// A rename onto a name another domain already has in that zone is a
	// conflict, not a failed write.
	if dom.Subdomain != before.Subdomain || dom.ZoneID != before.ZoneID {
		existing, _ := s.db.ListDomains(db.DomainFilter{})
		for _, d := range existing {
			if d.ID != dom.ID && strings.EqualFold(d.Subdomain, dom.Subdomain) && d.ZoneID == dom.ZoneID {
				writeError(w, http.StatusConflict, "subdomain already exists for this zone")
				return
			}
		}
	}
	if req.ServerID != nil {
		if _, err := s.db.GetServer(*req.ServerID); err != nil {
			writeError(w, http.StatusBadRequest, "server not found")
			return
		}
		if err := s.db.CheckPrimaryServer(dom.ID, *req.ServerID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		dom.ServerID = *req.ServerID
	}
	if req.Port != nil {
		if !dom.CertOnly && (*req.Port <= 0 || *req.Port > 65535) {
			writeError(w, http.StatusBadRequest, "port must be between 1 and 65535")
			return
		}
		dom.Port = *req.Port
	}
	if req.WebSocket != nil {
		dom.WebSocket = *req.WebSocket
	}
	if req.ForceHTTPS != nil {
		dom.ForceHTTPS = *req.ForceHTTPS
	}
	if req.SSLMode != nil {
		dom.SSLMode = *req.SSLMode
	}
	if len(req.ProxyConfig) > 0 {
		merged, err := mergeProxyConfig(dom.ProxyConfig, req.ProxyConfig)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		storedAuth := before.ProxyConfig.BasicAuth
		if req.BasicAuthFrom != nil {
			src, err := s.db.GetDomain(*req.BasicAuthFrom)
			if err != nil || src.ProxyConfig.BasicAuth == nil || src.ProxyConfig.BasicAuth.Password == "" {
				writeBadRequest(w, &fieldError{"basic_auth.password", "The domain to copy the password from has no password"})
				return
			}
			storedAuth = src.ProxyConfig.BasicAuth
		}
		if err := prepareAccess(&merged, storedAuth); err != nil {
			writeBadRequest(w, err)
			return
		}
		dom.ProxyConfig = merged
		// Validate the merged result: keys the request left out keep their
		// stored value and are rendered too.
		if err := validateProxyOptions(*dom); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.Proxied.Set {
		dom.Proxied = req.Proxied.Value
	}
	// Checked against the final zone, so moving a proxied domain into a zone
	// whose provider cannot proxy is refused too.
	if err := s.db.ValidateDomainProxied(dom.ZoneID, dom.CertOnly, dom.Proxied); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A rename onto "@", a move into a zone without CNAME flattening or onto
	// a tunnel edge.
	if err := s.db.ValidateDomainApex(dom.ZoneID, dom.Subdomain, dom.ServerID, dom.CertOnly); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	applyLoggingPatch(&dom.ProxyConfig, req.AccessLog, req.ErrorLogLevel)
	if err := s.db.CheckDomainBackendOptions(dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.TLSWildcard != nil {
		dom.ProxyConfig.TLSWildcard = *req.TLSWildcard
	}
	// Checked against the final subdomain, zone and TLS policy, so a rename to a
	// deeper name or a switch away from central TLS cannot leave a stale opt-in.
	if err := caddygen.ValidateTLSWildcard(*dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.db.CheckDomainRoutes(dom); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// On a tunnel edge the settings must work through the tunnel; a new
	// name, zone or agent also needs a zone the tunnel can route.
	tunnelWarnings, ok := s.checkDomainForTunnel(w, r, dom,
		dom.Subdomain != before.Subdomain || dom.ZoneID != before.ZoneID || dom.ServerID != before.ServerID)
	if !ok {
		return
	}

	// Mark as pending for reconciler to pick up
	dom.Status = models.DomainStatusPending

	// A move to another agent must leave a route tombstone for the old host on
	// the old agent before any push stops retaining the route's certificate
	// there; otherwise the old vhost survives while its certificate is pruned
	// (#148).
	now := time.Now().UTC()
	var move *db.DomainMove
	if req.ServerID != nil && before.ServerID != dom.ServerID {
		move, err = s.db.BeginDomainMove(&before, dom.ServerID, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to persist managed deletion identity for the old agent")
			return
		}
	}
	// A rename on the same agent leaves the old vhost file behind unless it
	// gets its own tombstone; UpdateDomain releases the old DNS record (#151).
	rename, err := s.db.BeginDomainRename(&before, dom, now)
	if err != nil {
		s.db.AbortDomainMove(move)
		writeError(w, http.StatusInternalServerError, "failed to persist managed deletion identity for the renamed host")
		return
	}

	if err := s.db.UpdateDomain(dom); err != nil {
		s.db.AbortDomainMove(move)
		s.db.AbortDomainRename(rename)
		writeDomainUpdateError(w, err, "failed to update domain")
		return
	}

	s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "update", dom.Subdomain)
	if before.ProxyConfig.TLSWildcard != dom.ProxyConfig.TLSWildcard {
		detail := dom.Subdomain + ": off"
		if dom.ProxyConfig.TLSWildcard {
			detail = dom.Subdomain + ": on; " + tls.WildcardSharedKeyWarning
		}
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "tls_wildcard_set", detail)
	}
	if models.ProxiedLabel(before.Proxied) != models.ProxiedLabel(dom.Proxied) {
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "proxied_set",
			fmt.Sprintf("%s: %s -> %s", dom.Subdomain, models.ProxiedLabel(before.Proxied), models.ProxiedLabel(dom.Proxied)))
	}

	// The artifact row is keyed to the old agent, so a cross-agent move drops
	// it; the new agent renders and reports a fresh one in its apply-ACK (§3).
	if removed, err := s.db.CompleteDomainMove(move); err != nil {
		log.Printf("move: failed to delete stale artifact for domain %d: %v", dom.ID, err)
	} else if removed {
		s.audit(r, "config_artifact", move.ArtifactID, "remove", "domain moved to another agent")
	}
	if err := s.db.ClaimDomainRoute(dom); err != nil {
		log.Printf("update: cannot drop colliding route tombstones for domain %d: %v", dom.ID, err)
	}
	if dropped, err := s.db.FinishDomainRename(rename); err != nil {
		log.Printf("update: cannot remove the old certificate of renamed domain %d: %v", dom.ID, err)
	} else if dropped {
		s.audit(r, "certificate", rename.OldHost, "deleted", "domain renamed to "+rename.NewHost+"; no remaining domain serves this host")
	}
	if move != nil {
		// Push the old agent so it removes the route at once.
		s.pushAgent(move.OldAgentID)
	}

	s.triggerAgentPush(dom.ServerID)
	// Switching between the zone wildcard and a per-host cert changes which
	// cert the host needs; issue it now rather than at the next scan.
	if rename != nil || before.ProxyConfig.TLSWildcard != dom.ProxyConfig.TLSWildcard {
		s.triggerCertIssuance(dom)
	}
	if rename != nil {
		s.triggerDNSReconcile(dom.ID)
	}
	// A tunnel edge's routes follow its domains' names and TLS settings.
	s.triggerTunnelRoutes(before.ServerID, dom.ServerID)
	if before.ServerID != dom.ServerID && rename == nil {
		// A move between an anchored edge and a tunnel edge changes the
		// record's target.
		s.triggerDNSReconcile(dom.ID)
	}

	// A hand-configured domain is served from its manual config, so the proxy
	// settings just saved are stored but do not reach the host. Say so instead
	// of a plain success; the dashboard shows the warning and offers the reset.
	shown := redactDomain(*dom)
	if proxyTouched && s.domainServedManually(dom) {
		writeJSON(w, http.StatusOK, domainUpdateResponse{
			Domain:         &shown,
			ManualOverride: true,
			Warning:        "saved, but this domain is served from a manual config, so these settings have no effect until it is reset to generated",
		})
		return
	}

	if tunnelWarnings != nil {
		writeJSON(w, http.StatusOK, domainTunnelResponse{Domain: shown, Warnings: tunnelWarnings})
		return
	}
	writeJSON(w, http.StatusOK, shown)
}

// domainUpdateResponse is the domain PUT reply when the change does not reach
// the host: the domain's fields plus the flag and warning.
type domainUpdateResponse struct {
	*models.Domain
	ManualOverride bool   `json:"manual_override"`
	Warning        string `json:"warning"`
}

// domainServedManually reports whether the reconciler pushes a manual config
// for this domain instead of rendering its settings: the row's own raw override
// or a manual "dom-<id>" artifact.
func (s *Server) domainServedManually(dom *models.Domain) bool {
	if dom.ManualConfig && !dom.ProxyConfig.RawConfig.IsZero() {
		return true
	}
	art, err := s.db.GetConfigArtifact(artifactIDForDomainID(dom.ID))
	return err == nil && art.Source == models.ArtifactSourceManual
}

// mergeProxyConfig applies a PUT request's proxy_config onto the stored one,
// key by key: a key the request leaves out keeps its stored value, a key set to
// null resets that field, and any other value replaces the field as a whole
// (maps and lists such as custom_request_headers or ip_allowlist are replaced,
// not merged). A null proxy_config changes nothing. Merging through the JSON
// form keeps fields added to ProxyConfig later covered without listing them.
func mergeProxyConfig(stored models.ProxyConfig, patch json.RawMessage) (models.ProxyConfig, error) {
	if isJSONNull(patch) {
		return stored, nil
	}
	var overlay map[string]json.RawMessage
	if err := json.Unmarshal(patch, &overlay); err != nil || overlay == nil {
		return stored, errors.New("proxy_config must be a JSON object")
	}
	storedJSON, err := json.Marshal(stored)
	if err != nil {
		return stored, fmt.Errorf("encode stored proxy_config: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(storedJSON, &fields); err != nil {
		return stored, fmt.Errorf("decode stored proxy_config: %w", err)
	}
	for key, value := range overlay {
		// encoding/json matches struct fields case-insensitively, so a stored
		// key that differs only in case would compete with the request's key.
		for existing := range fields {
			if strings.EqualFold(existing, key) {
				delete(fields, existing)
			}
		}
		if !isJSONNull(value) {
			fields[key] = value
		}
	}
	mergedJSON, err := json.Marshal(fields)
	if err != nil {
		return stored, fmt.Errorf("encode proxy_config: %w", err)
	}
	var merged models.ProxyConfig
	if err := json.Unmarshal(mergedJSON, &merged); err != nil {
		return stored, fmt.Errorf("invalid proxy_config: %w", err)
	}
	return merged, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// applyLoggingPatch copies the top-level logging fields of a create/update
// request onto the proxy config. Nil leaves the field as it is.
func applyLoggingPatch(pc *models.ProxyConfig, accessLog, errorLogLevel *string) {
	if accessLog != nil {
		pc.AccessLog = *accessLog
	}
	if errorLogLevel != nil {
		pc.ErrorLogLevel = *errorLogLevel
	}
}

// artifactIDForDomainID derives the stable artifact identity for a generated
// (model-backed) domain config, mirroring the reconciler's artifactIDForDomain
// and the agents_stream domainIDFromArtifactID round-trip ("dom-<id>").
func artifactIDForDomainID(domainID int64) string {
	return "dom-" + strconv.FormatInt(domainID, 10)
}

// guardChildDomains refuses to delete a parent (server, agent, or zone) while
// domains still reference it. It writes a 409 listing the blocking subdomains and
// returns true when deletion must abort. The foreign keys are ON DELETE RESTRICT,
// so the delete would fail anyway; the guard turns that into a useful answer.
// Domains must go through the reconciler teardown (reconcileDeletions) so their
// managed DNS records and certificates are removed and audited. The 409 body
// carries the domain list so a UI/CLI can offer an explicit cascade
// (?cascade=true) rather than guessing.
func (s *Server) guardChildDomains(w http.ResponseWriter, parent string, filter db.DomainFilter) bool {
	doms, err := s.db.ListDomains(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check for dependent domains")
		return true
	}
	if len(doms) == 0 {
		return false
	}
	names := make([]string, 0, len(doms))
	for _, d := range doms {
		names = append(names, d.Subdomain)
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":   fmt.Sprintf("%s still has %d domain(s); delete them first", parent, len(names)),
		"domains": names,
	})
	return true
}

// writeParentDeleteError answers a failed parent delete: 409 when a domain was
// added after the guard ran and the RESTRICT foreign key refused the delete,
// otherwise 404.
func writeParentDeleteError(w http.ResponseWriter, parent string, err error) {
	if errors.Is(err, db.ErrParentInUse) {
		writeError(w, http.StatusConflict, parent+" still has domains; delete them first")
		return
	}
	writeError(w, http.StatusNotFound, parent+" not found")
}

// DELETE /api/v1/domains/{id}
func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	// Persist the exact file-backend tombstone before the immediate push can stop
	// retaining the route's certificate.
	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	var tombstoneAgentID string
	var tombstone *helperprotocol.ManagedDeletion
	if !dom.CertOnly {
		srv, srvErr := s.db.GetServer(dom.ServerID)
		zone, zoneErr := s.db.GetZone(dom.ZoneID)
		if srvErr != nil || zoneErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to resolve managed deletion identity")
			return
		}
		backend := s.backendForDomain(srv)
		if backend == "nginx" || backend == "apache" {
			deletion := helperprotocol.ManagedDeletion{
				ResourceID: artifactIDForDomainID(dom.ID),
				Host:       dom.FQDN(zone.Name),
				Backend:    backend,
			}
			if err := s.db.UpsertManagedRouteTombstone(srv.AgentID, deletion, time.Now().UTC()); err != nil {
				writeError(w, http.StatusInternalServerError, "failed to persist managed deletion identity")
				return
			}
			tombstoneAgentID, tombstone = srv.AgentID, &deletion
		}
	}

	// Standby routes on failover backup agents (#74) get their tombstones
	// before any push leaves them out, like the primary's above. A failure is
	// only logged: the reconciler teardown writes them again before it pushes.
	standbyAgents, standbyErr := s.db.TombstoneStandbyRoutes(dom, time.Now().UTC())
	if standbyErr != nil {
		log.Printf("delete: standby route deletions for domain %d: %v", id, standbyErr)
	}

	// Set status to "deleting" — reconciler handles actual cleanup
	if err := s.db.UpdateDomainStatus(id, models.DomainStatusDeleting, ""); err != nil {
		if tombstone != nil {
			_ = s.db.DeleteManagedRouteTombstones(tombstoneAgentID, []helperprotocol.ManagedDeletion{*tombstone})
		}
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	s.audit(r, "domain", strconv.FormatInt(id, 10), "delete", "")
	// A full-sync push now excludes the deleting domain, so a connected agent
	// drops the route at once; DNS record + row cleanup follow right after in
	// the background teardown.
	s.triggerAgentPush(dom.ServerID)
	s.triggerTunnelRoutes(dom.ServerID)
	for _, agentID := range standbyAgents {
		s.pushAgent(agentID)
	}
	s.triggerDomainTeardown(id)

	writeJSON(w, http.StatusOK, map[string]string{"message": "domain marked for deletion"})
}

// GET /api/v1/domains/{id}/config
func (s *Server) handleGetDomainConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	// If manual config, return the stored override in its own backend's shape: a
	// JSON object for Caddy route JSON, or the native config text (a string) for
	// nginx/apache.
	if dom.ManualConfig && !dom.ProxyConfig.RawConfig.IsZero() {
		rc := dom.ProxyConfig.RawConfig
		backend := rc.Backend
		if backend == "" {
			backend = "caddy"
		}
		out := map[string]interface{}{"manual": true, "backend": backend, "manual_source": "domain"}
		if backend == "caddy" {
			var raw json.RawMessage
			if err := json.Unmarshal([]byte(rc.Content), &raw); err == nil {
				out["config"] = raw
			} else {
				out["config"] = rc.Content
			}
		} else {
			out["config"] = rc.Content
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	art, aErr := s.db.GetConfigArtifact(artifactIDForDomainID(id))

	// A manual artifact (raw edit on the Config page, kept host change, pinned
	// rollback) is pushed verbatim by the reconciler, so the domain's settings no
	// longer apply. Report it as manual here too: one answer to "is this domain
	// hand-configured?", whichever mechanism made it so. POST .../config/reset
	// clears both.
	if aErr == nil && art.Source == models.ArtifactSourceManual {
		out := map[string]interface{}{
			"manual": true, "backend": art.Backend, "applied": true,
			"manual_source": "artifact", "artifact_id": art.ID, "version": art.LiveVersion,
		}
		var raw json.RawMessage
		if art.Backend == "caddy" && json.Unmarshal([]byte(art.Content), &raw) == nil {
			out["config"] = raw
		} else {
			out["config"] = art.Content
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	// Prefer the applied artifact: the agent round-trips the config it actually
	// rendered and applied (real cert-store paths, real listener set) into the
	// store via its apply-ACK (§3/B1). Showing those bytes means an operator who
	// edits "the generated config" starts from what is genuinely on disk — a
	// fresh re-render here would have to guess agent-local paths and has already
	// produced manual configs pointing at cert files that do not exist.
	if aErr == nil && art.Content != "" {
		out := map[string]interface{}{"manual": false, "backend": art.Backend, "applied": true}
		var raw json.RawMessage
		if art.Backend == "caddy" && json.Unmarshal([]byte(art.Content), &raw) == nil {
			out["config"] = raw
		} else {
			out["config"] = art.Content
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	// No applied artifact yet (domain not pushed to its agent so far): fall back
	// to a fresh preview render with the conventional default paths.

	// Get server for upstream address
	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server not found")
		return
	}

	// Get zone for zone name
	zone, err := s.db.GetZone(dom.ZoneID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "zone not found")
		return
	}

	backend, config, err := s.renderDomainPreview(dom, srv, dom.FQDN(zone.Name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate config: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"manual":  false,
		"backend": backend,
		"config":  config,
	})
}

// renderDomainPreview renders the auto-generated config for a domain in the
// backend its serving agent actually runs (§5), so the dashboard's advanced view
// matches what the agent applies instead of always showing Caddy JSON. It returns
// the backend name plus the config: a JSON route object for built-in Caddy, or
// the native config text (a string) for nginx/apache. The cert/key paths are in
// the cert dir the agent reports (the default one for an agent that does not)
// so a TLS route previews its real listener. The custom error page is chosen
// as the reconciler chooses it, at a placeholder path.
func (s *Server) renderDomainPreview(dom *models.Domain, srv *models.Server, fqdn string) (backend string, config interface{}, err error) {
	agent, aErr := s.db.GetAgent(srv.AgentID)
	if aErr != nil {
		agent = nil
	}
	backend = agentBackend(agent)
	routeAddrs, err := s.db.PathRouteAddrs(*dom)
	if err != nil {
		return backend, nil, err
	}
	route := caddygen.ConfigFromDomain(*dom, fqdn, srv.Address, routeAddrs)
	s.applyAgentClientIP(agent, dom, &route)
	certDir := agentCertDir(agent)
	certPath, keyPath := previewCertPaths(certDir, fqdn)
	pagePath := ""
	if !route.IsRaw() && reconciler.ServesErrorPages(agent) {
		if page := s.previewErrorPage(dom.ID); page != nil {
			route.ErrorPage = &proxymodel.ErrorPageRef{Digest: page.Digest}
			pagePath = previewErrorPagePath(backend, certDir, page.Digest)
		}
	}

	switch backend {
	case "nginx":
		res, rErr := nginxgen.Render(nginxgen.Input{Route: route, CertPath: certPath, KeyPath: keyPath, ErrorPagePath: pagePath})
		if rErr != nil {
			return backend, nil, rErr
		}
		return backend, joinNginx(res.HTTPPreamble, res.Server), nil
	case "apache":
		res, rErr := apachegen.Render(apachegen.Input{Route: route, CertPath: certPath, KeyPath: keyPath, ErrorPagePath: pagePath})
		if rErr != nil {
			return backend, nil, rErr
		}
		return backend, joinBlocks(res.Preamble, res.VHost), nil
	default:
		caddyRoute, rErr := caddygen.GenerateRouteWith(route, caddygen.RouteOptions{ErrorPagePath: pagePath})
		if rErr != nil {
			return "caddy", nil, rErr
		}
		return "caddy", caddyRoute, nil
	}
}

// previewErrorPage is the page the reconciler would give domainID's route:
// the domain's own page, else the global one, else nil. The per-agent size
// budget is not applied; a domain whose own page does not fit the push shows
// the global page on the agent but its own page here.
func (s *Server) previewErrorPage(domainID int64) *proxymodel.ErrorPage {
	own, _, err := s.db.DomainErrorPage(domainID)
	if err == nil {
		return own
	}
	if !errors.Is(err, db.ErrNoDomainErrorPage) {
		log.Printf("config preview: domain %d: reading its error page: %v", domainID, err)
	}
	global, err := s.db.GlobalErrorPage()
	if err != nil {
		log.Printf("config preview: reading the global error page: %v", err)
		return nil
	}
	return global
}

// previewErrorPagePath is a placeholder path for the error page file in the
// preview, next to the cert dir as on a default install: errorpages-caddy for
// the built-in Caddy, errorpages for the root helper. An existing proxy applied
// without the helper keeps its pages under its own config dir instead.
func previewErrorPagePath(backend, certDir, digest string) string {
	dirName := "errorpages"
	if backend == "caddy" {
		dirName = "errorpages-caddy"
	}
	name := proxymodel.ErrorPageFileName(digest)
	if p := path.Join(path.Dir(certDir), dirName, name); proxymodel.ValidateErrorPagePath(p) == nil {
		return p
	}
	return path.Join(path.Dir(defaultAgentCertDir), dirName, name)
}

// applyAgentClientIP sets the ClientIP of dom's route on agent (nil: unknown)
// exactly as the reconciler does (reconciler.ApplyAgentClientIP), so the preview
// and the pushed route agree.
func (s *Server) applyAgentClientIP(agent *models.Agent, dom *models.Domain, route *proxymodel.Route) {
	target := ""
	if agent != nil {
		var err error
		if target, err = s.db.AgentTunnelTarget(agent.ID); err != nil {
			log.Printf("config preview: domain %d: %v", dom.ID, err)
		}
	}
	reconciler.ApplyAgentClientIP(agent, target, dom, route)
}

// applyServerClientIP is applyAgentClientIP for the agent of srv.
func (s *Server) applyServerClientIP(srv *models.Server, dom *models.Domain, route *proxymodel.Route) {
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil {
		agent = nil
	}
	s.applyAgentClientIP(agent, dom, route)
}

// backendForDomain reports the proxy backend the domain's serving agent renders
// with: its detected host proxy in existing mode, else the bundled Caddy. Mirrors
// the reconciler's backendForAgent so the preview agrees with what is pushed.
func (s *Server) backendForDomain(srv *models.Server) string {
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil {
		return "caddy"
	}
	return agentBackend(agent)
}

// agentBackend is backendForDomain for a known agent; nil renders Caddy.
func agentBackend(agent *models.Agent) string {
	if agent != nil && agent.ProxyMode == "existing" && agent.ProxyDetection != nil && agent.ProxyDetection.Kind != "" {
		return agent.ProxyDetection.Kind
	}
	return "caddy"
}

// previewCertPaths returns the cert/key paths for a host in certDir, matching
// the agent cert store's file-naming: <host>.crt for the leaf+chain and
// <host>.key.plain for the proxy-readable key. That is the common case — an
// agent with an at-rest key encrypts the stored key as <host>.key.enc and
// materializes the plaintext sibling the proxy actually loads. An agent
// without an at-rest key stores the key as plaintext <host>.key and serves
// that path instead; the preview assumes the encrypted layout since it cannot
// know the agent's key configuration (the operator adjusts if needed).
func previewCertPaths(certDir, fqdn string) (certPath, keyPath string) {
	base := sanitizeHostForPreview(fqdn)
	return certDir + "/" + base + ".crt", certDir + "/" + base + ".key.plain"
}

// sanitizeHostForPreview mirrors certstore.SanitizeHost for preview file names
// without importing agent-side code into the orchestrator: map a leading wildcard
// label to "_wildcard." and drop path separators.
func sanitizeHostForPreview(host string) string {
	h := strings.TrimSpace(host)
	h = strings.ReplaceAll(h, "*.", "_wildcard.")
	h = strings.ReplaceAll(h, "/", "_")
	h = strings.ReplaceAll(h, "\\", "_")
	h = strings.ReplaceAll(h, "..", "_")
	return h
}

// joinNginx assembles an nginx preview: the http-context preamble (if any)
// followed by the server block, matching how the agent's nginx backend composes
// the artifact.
func joinNginx(preamble, server string) string {
	if preamble == "" {
		return server
	}
	if !strings.HasSuffix(preamble, "\n") {
		preamble += "\n"
	}
	return preamble + "\n" + server
}

// joinBlocks assembles an apache preview: the global-context preamble (if any)
// followed by the VirtualHost block.
func joinBlocks(preamble, vhost string) string {
	if preamble == "" {
		return vhost
	}
	if !strings.HasSuffix(preamble, "\n") {
		preamble += "\n"
	}
	return preamble + "\n" + vhost
}

// PUT /api/v1/domains/{id}/config — pin a hand-written config for the domain.
// It goes through the same check as a raw edit on the Config page and, once the
// agent has reported the domain's "dom-<id>" artifact, lands as a manual
// version of that artifact: one pinned model, so the Domains and Config pages
// show the same state and history. Before the first apply there is no artifact
// yet, so the override is kept on the domain row until the agent reports one.
func (s *Server) handleUpdateDomainConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	if refuseDeletingDomain(w, dom) {
		return
	}

	var req struct {
		Config json.RawMessage `json:"config"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server not found")
		return
	}

	// Built-in Caddy carries route JSON; nginx/apache carry their native config
	// text (sent as a JSON string).
	backend := s.backendForDomain(srv)
	var content string
	switch backend {
	case "nginx", "apache":
		if err := json.Unmarshal(req.Config, &content); err != nil {
			writeError(w, http.StatusBadRequest, "config for "+backend+" must be the native config as a JSON string")
			return
		}
	default:
		backend = "caddy"
		if len(bytes.TrimSpace(req.Config)) == 0 {
			writeError(w, http.StatusBadRequest, "config is empty")
			return
		}
		content = string(req.Config)
	}

	// The agent's current backend decides the format, not the artifact's stored
	// label: an artifact first applied before the agent reported its proxy kind
	// can still carry "caddy" on an nginx/apache host, and the reconciler pushes
	// pinned bytes with the agent's backend too.
	art, artErr := s.db.GetConfigArtifact(artifactIDForDomainID(id))
	// Refuse what the agent could never apply before it is pushed and takes
	// the domain down, with the Config page's rules and messages.
	if vErr := validateArtifactContent(backend, content); vErr != nil {
		writeError(w, http.StatusBadRequest, vErr.Error())
		return
	}

	if artErr == nil {
		s.pinDomainArtifact(w, r, dom, art, content)
		return
	}
	if !errors.Is(artErr, db.ErrArtifactNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to read the domain's config artifact")
		return
	}

	dom.ManualConfig = true
	dom.ProxyConfig.RawConfig = models.RawConfig{Backend: backend, Content: content}
	dom.Status = models.DomainStatusPending

	if err := s.db.UpdateDomain(dom); err != nil {
		writeDomainUpdateError(w, err, "failed to update domain config")
		return
	}

	s.audit(r, "domain", strconv.FormatInt(id, 10), "update_config", "manual config set")
	s.triggerAgentPush(dom.ServerID)

	writeJSON(w, http.StatusOK, map[string]any{"message": "manual config set", "pinned": true})
}

// pinDomainArtifact stores content as a manual version of the domain's
// artifact, the same way a raw edit on the Config page does, and clears a raw
// override left on the domain row so only the artifact decides what is served.
func (s *Server) pinDomainArtifact(w http.ResponseWriter, r *http.Request, dom *models.Domain, art *models.ConfigArtifact, content string) {
	wasGenerated := art.Source == models.ArtifactSourceGenerated
	note := versionNote(noteRawEdit, nil, wasGenerated)
	ver, changed, err := s.db.StageConfigArtifactVersion(art.ID, content, models.ArtifactSourceManual, actorFromCtx(r), note)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save the config")
		return
	}
	if dom.ManualConfig || !dom.ProxyConfig.RawConfig.IsZero() {
		dom.ManualConfig = false
		dom.ProxyConfig.RawConfig = models.RawConfig{}
		if err := s.db.UpdateDomain(dom); err != nil {
			writeDomainUpdateError(w, err, "failed to update domain config")
			return
		}
		changed = true
	}
	if changed {
		detail := "raw edit from the domain dialog"
		if wasGenerated {
			detail += " (generated → manual)"
		}
		s.audit(r, "config_artifact", art.ID, "edit", detail)
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "update_config", "manual config pinned as "+art.ID)
		s.pushAgent(art.AgentID)
	}
	resp := map[string]any{"message": "manual config set", "pinned": true, "artifact_id": art.ID}
	if ver != nil {
		resp["version"] = ver.Version
	}
	writeJSON(w, http.StatusOK, resp)
}

// resetDomainArtifact returns the domain's current "dom-<id>" artifact to model
// authority before a config edit or reset is pushed.
// The reconciler treats a manual artifact as authoritative and pushes its stored
// bytes verbatim, ignoring the domain row entirely — so after a config reset (or
// a new manual config on the row) the old bytes would be re-pushed, the agent
// would ACK identical content, and AppendConfigArtifactVersion's semantic-equality
// gate would return before the source-updating UPDATE: source stays "manual" and
// the row change never reaches the agent. Resetting source/drift authority breaks
// that loop while retaining the canonical target identity and version history.
func (s *Server) resetDomainArtifact(r *http.Request, domainID int64) {
	artifactID := artifactIDForDomainID(domainID)
	err := s.db.ResetConfigArtifactToDomainModel(artifactID)
	if err != nil {
		// No artifact is the common case (nothing to reset); anything else is a
		// real lookup failure that would leave a stale manual artifact silently
		// overriding the domain row — make it visible.
		if !errors.Is(err, db.ErrArtifactNotFound) {
			log.Printf("resetDomainArtifact: resetting artifact %s: %v", artifactID, err)
		}
		return
	}
	s.audit(r, "config_artifact", artifactID, "reset", "artifact authority reset; agent re-renders from the domain model")
}

// POST /api/v1/domains/{id}/config/reset
func (s *Server) handleResetDomainConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}

	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}

	if refuseDeletingDomain(w, dom) {
		return
	}

	dom.ManualConfig = false
	dom.ProxyConfig.RawConfig = models.RawConfig{}
	dom.Status = models.DomainStatusPending

	if err := s.db.UpdateDomain(dom); err != nil {
		writeDomainUpdateError(w, err, "failed to reset domain config")
		return
	}

	s.audit(r, "domain", strconv.FormatInt(id, 10), "reset_config", "manual config cleared")
	// A drift-accepted (manual) artifact would override the cleared row on the
	// next push; remove it so the push below renders from the domain model again.
	s.resetDomainArtifact(r, id)
	s.triggerAgentPush(dom.ServerID)

	writeJSON(w, http.StatusOK, map[string]string{"message": "config reset to auto-generated"})
}

// POST /api/v1/domains/{id}/dns/takeover — admin override that authorizes NurProxy
// to overwrite a conflicting pre-existing DNS record (an A record, or a CNAME to a
// different target) with the desired CNAME → agent FQDN, using the zone provider's
// own stored credentials. The default reconcile path never touches a record it did
// not create; this is the explicit, audited escape hatch for migrating an existing
// domain whose public DNS predates NurProxy. It also re-pushes the agent's routes so
// the now-resolvable domain re-renders with its certificate.
//
// With ?dry_run=true nothing is changed: the response carries the plan, i.e. every
// record at the name the takeover would delete (MX, TXT and the like included) and
// the CNAME it would leave. The response of a real takeover carries the plan it
// carried out. A body {"expect_delete": [ids]} (the ids from the preview) makes
// the takeover refuse with 409 when the records at the name changed since. Takeover makes NurProxy the owner of the record (dns_managed=true):
// deleting the domain later deletes the record.
func (s *Server) handleDomainDNSTakeover(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}
	if s.takeover == nil {
		writeError(w, http.StatusServiceUnavailable, "DNS takeover unavailable (reconciler not wired)")
		return
	}
	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if dom.CertOnly {
		writeError(w, http.StatusConflict, "domain is cert-only; NurProxy does not manage its public DNS")
		return
	}
	if dom.Status == models.DomainStatusDeleting {
		writeError(w, http.StatusConflict, "domain is being deleted")
		return
	}

	dryRun := false
	if v := r.URL.Query().Get("dry_run"); v != "" {
		b, pErr := strconv.ParseBool(v)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, "dry_run must be true or false")
			return
		}
		dryRun = b
	}
	if dryRun {
		plan, err := s.takeover.PreviewDomainDNSTakeover(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusBadGateway, "DNS takeover preview failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"dry_run": true,
			"message": takeoverPlanSummary(plan, true),
			"plan":    plan,
		})
		return
	}

	var req struct {
		// ExpectDelete: the record ids the caller saw in the preview. Absent
		// (null) skips the check; [] expects no record to be deleted.
		ExpectDelete []string `json:"expect_delete"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	plan, err := s.takeover.TakeoverDomainDNS(r.Context(), id, req.ExpectDelete)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, models.ErrDNSTakeoverPlanChanged) || errors.Is(err, models.ErrDNSTakeoverRefused) {
			code = http.StatusConflict
		}
		writeError(w, code, "DNS takeover failed: "+err.Error())
		return
	}
	s.audit(r, "domain", strconv.FormatInt(id, 10), "dns_takeover", dom.Subdomain)

	writeJSON(w, http.StatusOK, map[string]any{
		"message": takeoverPlanSummary(plan, false) + "; routes were re-pushed",
		"plan":    plan,
	})
}

// takeoverPlanSummary is a one-line description of a takeover plan, as it
// would happen (preview) or as it happened.
func takeoverPlanSummary(plan *models.DNSTakeoverPlan, preview bool) string {
	// At the apex of a provider without CNAME flattening the takeover leaves
	// A/AAAA records with the agent's addresses, never a CNAME.
	kind := "CNAME"
	if plan.Address {
		kind = "A/AAAA records"
	}
	var b strings.Builder
	switch plan.Action {
	case models.DNSTakeoverAdopt:
		if preview {
			fmt.Fprintf(&b, "would take ownership of the existing %s %s -> %s; nothing is deleted", kind, plan.FQDN, plan.Target)
		} else {
			fmt.Fprintf(&b, "took ownership of the existing %s %s -> %s", kind, plan.FQDN, plan.Target)
		}
	case models.DNSTakeoverCreate:
		if preview {
			fmt.Fprintf(&b, "%s is free; would create %s -> %s; nothing is deleted", plan.FQDN, kind, plan.Target)
		} else {
			fmt.Fprintf(&b, "created %s %s -> %s", kind, plan.FQDN, plan.Target)
		}
	default:
		recs := make([]string, len(plan.Delete))
		for i, rec := range plan.Delete {
			recs[i] = rec.Type + " " + rec.Content
		}
		verb := "deleted"
		if preview {
			verb = "would delete"
		}
		fmt.Fprintf(&b, "%s %d record(s) at %s (%s) and create %s -> %s", verb, len(plan.Delete), plan.FQDN, strings.Join(recs, ", "), kind, plan.Target)
	}
	return b.String()
}

// cascadeRequested reports whether the request opts into cascade deletion
// (?cascade=true, #104).
func cascadeRequested(r *http.Request) bool {
	return strings.EqualFold(r.URL.Query().Get("cascade"), "true")
}

// cascadeDeleteParent implements the opt-in cascade (#104): every domain still
// referencing the parent is soft-deleted THROUGH the reconciler (the same
// status=deleting path a direct domain delete takes, so DNS records, certs and
// artifacts are torn down and audited), and the parent removal itself is
// deferred — recorded in pending_parent_deletions and finalized by the
// reconciler once the last domain is gone. Never a raw DB cascade: that is
// exactly the teardown leak the 409 guard exists to prevent.
func (s *Server) cascadeDeleteParent(w http.ResponseWriter, r *http.Request, entityType, entityID string, filter db.DomainFilter) {
	doms, err := s.db.ListDomains(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list dependent domains")
		return
	}

	marked := 0
	pushTargets := map[string]bool{}
	for i := range doms {
		dom := &doms[i]
		if dom.Status == models.DomainStatusDeleting {
			continue // already on its way out
		}
		if err := s.db.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to mark domain for deletion")
			return
		}
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "delete", fmt.Sprintf("cascade via %s %s", entityType, entityID))
		pushTargets[dom.ServerID] = true
		marked++
	}
	if err := s.db.AddPendingParentDeletion(db.PendingParentDeletion{
		EntityType: entityType, EntityID: entityID, Actor: actorFromCtx(r),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record pending deletion")
		return
	}
	s.audit(r, entityType, entityID, "delete_cascade_requested", fmt.Sprintf("%d domain(s) marked for deletion; parent removal deferred to teardown", marked))

	// Connected agents drop the routes immediately; DNS/cert/row cleanup and the
	// parent removal follow in the reconciler.
	for srvID := range pushTargets {
		s.triggerAgentPush(srvID)
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"message": fmt.Sprintf("%s deletion deferred: %d domain(s) marked for deletion; the %s is removed once their teardown finishes", entityType, marked, entityType),
		"domains": marked,
	})
}

// domainRetryResponse tells the dashboard what a retry set in motion, so it can
// say plainly when nothing can happen until an agent comes back.
type domainRetryResponse struct {
	Message string `json:"message"`
	// Pushed lists the agents whose routes were pushed again.
	Pushed []string `json:"pushed"`
	// Offline lists the agents that will only get the change when they reconnect.
	Offline []string `json:"offline,omitempty"`
	// DNS is true when a DNS pass for the domain was started.
	DNS bool `json:"dns"`
	// Certificate is true when central TLS issuance was asked for.
	Certificate bool `json:"certificate"`
}

// POST /api/v1/domains/{id}/retry runs the work for one domain again now
// instead of at the next reconcile cycle: the route push to its agent(s), its
// DNS pass and, for central TLS, certificate issuance. Errors recorded on the
// domain are replaced by the outcome of those passes as they finish.
func (s *Server) handleRetryDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}
	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if dom.Status == models.DomainStatusDeleting {
		writeError(w, http.StatusConflict, "domain is being deleted")
		return
	}
	one := []models.Domain{*dom}
	s.fillFailover(one)
	*dom = one[0]

	resp := domainRetryResponse{Pushed: []string{}}
	seen := map[string]bool{}
	serverIDs := append([]string{dom.ServerID}, dom.BackupServerIDs...)
	for _, sid := range serverIDs {
		srv, err := s.db.GetServer(sid)
		if err != nil || seen[srv.AgentID] {
			continue
		}
		seen[srv.AgentID] = true
		agent, err := s.db.GetAgent(srv.AgentID)
		if err != nil {
			continue
		}
		if agent.Status == models.AgentStatusOffline {
			resp.Offline = append(resp.Offline, agent.Name)
			continue
		}
		s.pushAgent(agent.ID)
		resp.Pushed = append(resp.Pushed, agent.Name)
	}
	if !dom.CertOnly {
		if _, ok := s.takeover.(dnsReconciler); ok {
			s.triggerDNSReconcile(dom.ID)
			resp.DNS = true
		}
	}
	if s.issuer != nil && caddygen.TLSPolicyForDomain(*dom) == proxymodel.TLSPolicyCentral {
		s.triggerCertIssuance(dom)
		resp.Certificate = true
	}

	switch {
	case len(resp.Pushed) == 0 && len(resp.Offline) > 0:
		resp.Message = "agent offline: the change is applied when " + strings.Join(resp.Offline, ", ") + " reconnects"
	default:
		resp.Message = "retry started"
	}
	detail := dom.Subdomain
	if len(resp.Offline) > 0 {
		detail += "; offline: " + strings.Join(resp.Offline, ", ")
	}
	s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "retry", detail)
	writeJSON(w, http.StatusOK, resp)
}
