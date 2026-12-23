package api

import (
	"archive/zip"
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// certHostLocker is implemented by the TLS renewer: it exposes the per-host
// issuance lock so an import never races an ACME order for the same host.
type certHostLocker interface {
	TryLockHost(host string) (unlock func(), ok bool)
}

// PUT /api/v1/domains/{id}/certificate imports an operator-provided certificate
// for the domain's host (#80). It is the migration path for a host that already
// has a valid certificate, typically when Let's Encrypt would refuse a duplicate
// order. The bundle is validated, stored host-keyed with its key encrypted like
// an issued cert, and pushed to the serving agent right away. Central renewal
// replaces it with an ACME cert for the same host once it enters the renew window,
// unless the request sets "keep": true (false hands it back to renewal; leaving
// it out keeps whatever the host had before).
func (s *Server) handleImportDomainCertificate(w http.ResponseWriter, r *http.Request) {
	dom, host, ok := s.certificateDomain(w, r)
	if !ok {
		return
	}

	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Keep    *bool  `json:"keep"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bundle, err := tls.ValidateImportedBundle([]byte(req.CertPEM), []byte(req.KeyPEM), host, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, "certificate rejected: "+err.Error())
		return
	}

	unlock, ok := s.lockCertHost(w, host)
	if !ok {
		return
	}
	defer unlock()

	resp, ok := s.storeDomainCertificate(w, dom, host, bundle)
	if !ok {
		return
	}
	if err := s.db.SetCertOrigin(host, ""); err != nil {
		log.Printf("api: recording certificate origin for %s: %v", host, err)
	}
	if req.Keep != nil {
		if err := s.db.SetCertKeepImported(host, *req.Keep); err != nil {
			// The certificate is stored and served; only the keep mark is
			// missing, which the operator can set again from the views.
			log.Printf("api: keep flag for imported certificate %s: %v", host, err)
			resp["warning"] = "certificate imported, but the keep setting was not saved; set it again"
		}
	}
	kept, err := s.db.KeptImportedHosts()
	if err != nil {
		log.Printf("api: reading keep flag for %s: %v", host, err)
	}
	resp["keep"] = kept[host]
	detail := fmt.Sprintf("domain %d, %d name(s), expires %s; ACME renewal takes over from %s",
		dom.ID, len(bundle.Names), auditTime(bundle.NotAfter), auditTime(resp["renewal_after"].(time.Time)))
	if kept[host] {
		delete(resp, "renewal_after")
		delete(resp, "warning")
		detail = fmt.Sprintf("domain %d, %d name(s), expires %s; kept, automatic renewal will not replace it",
			dom.ID, len(bundle.Names), auditTime(bundle.NotAfter))
	}
	s.audit(r, "certificate", host, "cert_imported", detail)
	s.triggerAgentPush(dom.ServerID)
	resp["message"] = "certificate imported; pushing to the serving agent"
	writeJSON(w, http.StatusOK, resp)
}

// auditTime writes an instant into an audit detail as a full UTC timestamp, so
// a reader can show it in their own time zone. A bare UTC date would name the
// previous or next day for anyone east or west of Greenwich.
func auditTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// certificateDomain resolves the {id} domain for a certificate import or
// adoption and its host. It writes the error response and returns ok=false
// when the domain is missing, being deleted, or not served with central TLS.
func (s *Server) certificateDomain(w http.ResponseWriter, r *http.Request) (*models.Domain, string, bool) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return nil, "", false
	}
	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return nil, "", false
	}
	if dom.Status == models.DomainStatusDeleting {
		writeError(w, http.StatusConflict, "domain is being deleted")
		return nil, "", false
	}
	// Only central-TLS domains are served from the certificate store. Importing
	// for self-acme or TLS-off would store a cert nothing ever uses.
	if policy := caddygen.TLSPolicyForDomain(*dom); policy != proxymodel.TLSPolicyCentral {
		writeError(w, http.StatusConflict, fmt.Sprintf("domain TLS policy is %q; imported certificates are only served for central TLS", policy))
		return nil, "", false
	}
	zone, err := s.db.GetZone(dom.ZoneID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot resolve domain zone")
		return nil, "", false
	}
	return dom, dom.FQDN(zone.Name), true
}

// lockCertHost takes the renewer's per-host lock so an ACME order for the
// same host cannot finish in between and overwrite the stored bundle. It
// refuses rather than waits: an order can take minutes.
func (s *Server) lockCertHost(w http.ResponseWriter, host string) (func(), bool) {
	locker, ok := s.issuer.(certHostLocker)
	if !ok {
		return func() {}, true
	}
	unlock, locked := locker.TryLockHost(host)
	if !locked {
		writeError(w, http.StatusConflict, "certificate issuance for "+host+" is in progress; retry in a minute")
		return nil, false
	}
	return unlock, true
}

// storeDomainCertificate stores a validated bundle for the domain's host as an
// imported certificate and returns the response fields shared by import and
// adoption. The caller holds the host lock, audits and pushes.
func (s *Server) storeDomainCertificate(w http.ResponseWriter, dom *models.Domain, host string, bundle *tls.ImportedBundle) (map[string]any, bool) {
	now := time.Now().UTC()
	cert := &models.Certificate{
		ID:        host, // host-keyed like issued certs; the upsert replaces any existing one
		Host:      host,
		Names:     bundle.Names,
		CertPEM:   bundle.CertPEM,
		KeyPEM:    bundle.KeyPEM,
		IssuedAt:  bundle.NotBefore,
		ExpiresAt: bundle.NotAfter,
		Source:    models.CertSourceImported,
	}
	if err := s.db.ImportCertificateForDomain(dom.ID, cert); err != nil {
		if errors.Is(err, db.ErrDomainDeleting) {
			writeError(w, http.StatusConflict, "domain is being deleted")
			return nil, false
		}
		writeError(w, http.StatusInternalServerError, "failed to store certificate")
		return nil, false
	}

	renewFrom := bundle.NotAfter.Add(-tls.DefaultRenewWindow).UTC()
	resp := map[string]any{
		"host":          host,
		"names":         bundle.Names,
		"source":        models.CertSourceImported,
		"expires_at":    bundle.NotAfter.UTC(),
		"renewal_after": renewFrom,
	}
	if !renewFrom.After(now) {
		resp["warning"] = "certificate is already inside the renew window; ACME renewal will replace it on the next scan"
	}
	return resp, true
}

// GET /api/v1/domains/{id}/certificate reports the certificate that serves the
// domain (F4): the same entry GET /certificates lists for its host, or state
// "none" when NurProxy provides no certificate for it (TLS off, self-ACME).
func (s *Server) handleGetDomainCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}
	snap, err := s.loadCertSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read certificates")
		return
	}
	dom := snap.domain(id)
	if dom == nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	host, fqdn := snap.certHostFor(dom)
	if host == "" {
		writeJSON(w, http.StatusOK, certificateInfo{
			Host: fqdn, DomainIDs: []int64{dom.ID}, Domains: []string{fqdn},
			Names: []string{}, State: certStateNone,
		})
		return
	}
	for _, info := range s.buildCertificates(snap) {
		if info.Host == host {
			writeJSON(w, http.StatusOK, info)
			return
		}
	}
	// buildCertificates lists every central-TLS host, so this is unreachable
	// unless the domain changed between the two reads.
	writeError(w, http.StatusNotFound, "certificate not found")
}

// PUT /api/v1/domains/{id}/certificate/keep   body {"keep": true|false}
//
// Keeps the domain's uploaded or adopted certificate: central renewal no
// longer replaces it with an ACME certificate when it nears expiry, and the
// certificate views warn instead. keep=false hands it back to renewal.
func (s *Server) handleKeepDomainCertificate(w http.ResponseWriter, r *http.Request) {
	dom, host, ok := s.certificateDomain(w, r)
	if !ok {
		return
	}
	var req struct {
		Keep *bool `json:"keep"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Keep == nil {
		writeError(w, http.StatusBadRequest, "keep is required")
		return
	}
	if err := s.db.SetCertKeepImported(host, *req.Keep); err != nil {
		switch {
		case errors.Is(err, db.ErrCertNotFound):
			writeError(w, http.StatusNotFound, "no certificate stored for "+host)
		case errors.Is(err, db.ErrCertNotImported):
			writeError(w, http.StatusConflict, "only an uploaded or adopted certificate can be kept")
		default:
			log.Printf("api: keep certificate %s: %v", host, err)
			writeError(w, http.StatusInternalServerError, "failed to update the certificate")
		}
		return
	}
	if *req.Keep {
		s.audit(r, "certificate", host, "cert_keep", fmt.Sprintf("domain %d: keeping the uploaded certificate; automatic renewal will not replace it", dom.ID))
	} else {
		s.audit(r, "certificate", host, "cert_keep_released", fmt.Sprintf("domain %d: automatic renewal may replace the uploaded certificate again", dom.ID))
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": host, "keep": *req.Keep})
}

// GET /api/v1/domains/{id}/certificate/download?part=fullchain|key
//
// Hands out the PEM serving the domain: "fullchain" (the default) is the
// certificate with its chain, "key" the private key. A wildcard consumer gets
// the shared zone certificate. Every download is audited, the key separately.
func (s *Server) handleDownloadDomainCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}
	part := r.URL.Query().Get("part")
	if part == "" {
		part = "fullchain"
	}
	if part != "fullchain" && part != "key" {
		writeError(w, http.StatusBadRequest, `part must be "fullchain" or "key"`)
		return
	}
	cert, host, fqdn, ok := s.servedCertificate(w, id, "download")
	if !ok {
		return
	}
	body, name, what := cert.CertPEM, agentCertBase(host)+"-fullchain.pem", "full chain"
	if part == "key" {
		body, name, what = cert.KeyPEM, agentCertBase(host)+"-privkey.pem", "private key"
	}
	if strings.TrimSpace(body) == "" {
		writeError(w, http.StatusNotFound, "the stored certificate has no "+what)
		return
	}
	s.audit(r, "certificate", host, "cert_downloaded", fmt.Sprintf("%s downloaded via domain %s", what, fqdn))
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// servedCertificate reads the stored certificate that serves domain id, for a
// download or export: a wildcard consumer gets the shared zone certificate. It
// writes a 404 and returns ok=false when the domain is unknown, NurProxy
// provides no certificate for it, or none has been issued yet. host is the
// certificate's host, fqdn the domain's name.
func (s *Server) servedCertificate(w http.ResponseWriter, id int64, purpose string) (*models.Certificate, string, string, bool) {
	snap, err := s.loadCertSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read certificates")
		return nil, "", "", false
	}
	dom := snap.domain(id)
	if dom == nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return nil, "", "", false
	}
	host, fqdn := snap.certHostFor(dom)
	if host == "" {
		writeError(w, http.StatusNotFound, "NurProxy provides no certificate for "+fqdn)
		return nil, "", "", false
	}
	cert, err := s.db.GetCertificate(host)
	if err != nil {
		if errors.Is(err, db.ErrCertNotFound) {
			writeError(w, http.StatusNotFound, "no certificate issued for "+host+" yet")
			return nil, "", "", false
		}
		log.Printf("api: reading certificate %s for %s: %v", host, purpose, err)
		writeError(w, http.StatusInternalServerError, "failed to read the certificate")
		return nil, "", "", false
	}
	return cert, host, fqdn, true
}

// POST /api/v1/domains/{id}/certificate/export   body {"format": "zip", "include_key": bool}
//
// Hands out the certificate serving the domain as one archive in the certbot
// layout: cert.pem (the leaf), chain.pem (the intermediates, empty for a
// self-signed certificate), fullchain.pem (both) and, only with include_key,
// privkey.pem. A wildcard consumer gets the shared zone certificate. It is a
// POST so a link or prefetch can never pull the key. Every export is audited
// with its format and whether the key was in it; "pfx" is not supported yet.
func (s *Server) handleExportDomainCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return
	}
	var req struct {
		Format     string `json:"format"`
		IncludeKey bool   `json:"include_key"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch req.Format {
	case "zip":
	case "pfx":
		writeError(w, http.StatusBadRequest, `format "pfx" is not supported yet; use "zip"`)
		return
	default:
		writeError(w, http.StatusBadRequest, `format must be "zip"`)
		return
	}
	cert, host, fqdn, ok := s.servedCertificate(w, id, "export")
	if !ok {
		return
	}
	leaf, chain := splitCertChain(cert.CertPEM)
	if leaf == "" {
		writeError(w, http.StatusNotFound, "the stored certificate has no certificate")
		return
	}
	if req.IncludeKey && strings.TrimSpace(cert.KeyPEM) == "" {
		writeError(w, http.StatusNotFound, "the stored certificate has no private key")
		return
	}
	files := []struct{ name, body string }{
		{"cert.pem", leaf},
		{"chain.pem", chain},
		{"fullchain.pem", cert.CertPEM},
	}
	if req.IncludeKey {
		files = append(files, struct{ name, body string }{"privkey.pem", cert.KeyPEM})
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	modified := time.Now()
	for _, f := range files {
		fh := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: modified}
		// Unix modes travel with the entries so that unzip keeps the key
		// private, as certbot does, instead of applying the umask default.
		if f.name == "privkey.pem" {
			fh.SetMode(0o600)
		} else {
			fh.SetMode(0o644)
		}
		fw, err := zw.CreateHeader(fh)
		if err == nil {
			_, err = fw.Write([]byte(f.body))
		}
		if err != nil {
			log.Printf("api: building certificate export for %s: %v", host, err)
			writeError(w, http.StatusInternalServerError, "failed to build the archive")
			return
		}
	}
	if err := zw.Close(); err != nil {
		log.Printf("api: building certificate export for %s: %v", host, err)
		writeError(w, http.StatusInternalServerError, "failed to build the archive")
		return
	}
	key := "no private key"
	if req.IncludeKey {
		key = "private key included"
	}
	s.audit(r, "certificate", host, "cert_exported", fmt.Sprintf("%s export, %s, via domain %s", req.Format, key, fqdn))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", agentCertBase(host)+"-certificate.zip"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// splitCertChain splits a full-chain PEM into its first certificate (the
// leaf) and the certificates after it (the chain), each re-encoded as PEM.
// Blocks other than CERTIFICATE are dropped.
func splitCertChain(fullchain string) (leaf, chain string) {
	var leafBuf, chainBuf bytes.Buffer
	rest := []byte(fullchain)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		out := &chainBuf
		if leafBuf.Len() == 0 {
			out = &leafBuf
		}
		_ = pem.Encode(out, &pem.Block{Type: block.Type, Bytes: block.Bytes})
	}
	return leafBuf.String(), chainBuf.String()
}
