package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// --- audit ---------------------------------------------------------------

// auditPage is the GET /api/v1/audit-log answer.
type auditPage struct {
	Entries []models.AuditLogEntry `json:"entries"`
	Total   int                    `json:"total"`
}

func cmdAudit(args []string) {
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(os.Stderr, auditHelp)
		os.Exit(2)
	}
	var entityType, entity, q, since, until, source string
	var problems bool
	var limit int
	c, _, _ := parseClient("audit", args, "", func(fs *flag.FlagSet) {
		fs.StringVar(&entityType, "type", "", "Only these object types, comma-separated (agent, domain, server, certificate, zone, provider, system)")
		fs.StringVar(&entity, "entity", "", "Only this object: its ID, name or FQDN (agent, domain, server, zone, provider, certificate host)")
		fs.BoolVar(&problems, "problems", false, "Only failures and warnings")
		fs.StringVar(&q, "q", "", "Search action and details")
		fs.StringVar(&since, "since", "", "From this time: RFC 3339, or an age like 30m, 24h, 7d")
		fs.StringVar(&until, "until", "", "Up to this time: RFC 3339, or an age like 1h")
		fs.StringVar(&source, "source", "", "Only this channel (ui, api, mcp, agent, system, dryrun)")
		fs.IntVar(&limit, "limit", 50, "How many entries (at most 1000)")
	})
	if entity != "" {
		t, id, err := resolveAuditEntity(auditLookup{c}, entityType, entity)
		if err != nil {
			fatalf("audit: %v", err)
		}
		entityType, entity = t, id
	}
	path, err := auditQuery(entityType, entity, q, since, until, source, problems, limit, time.Now())
	if err != nil {
		fatalf("audit: %v", err)
	}
	raw, err := c.get(path)
	if err != nil {
		fatalf("%v", err)
	}
	if c.asJSON {
		c.emit(raw, "")
		return
	}
	var page auditPage
	if err := json.Unmarshal(raw, &page); err != nil {
		fatalf("audit: unexpected answer: %v", err)
	}
	if len(page.Entries) == 0 {
		fmt.Println("no matching entries")
		return
	}
	rows := make([][]string, len(page.Entries))
	for i, e := range page.Entries {
		rows[i] = []string{
			e.CreatedAt.Local().Format("2006-01-02 15:04:05"),
			dash(e.Severity), auditSubject(e), e.Action, dash(e.Source), truncate(e.Details, 80),
		}
	}
	printTable([]string{"TIME", "LEVEL", "OBJECT", "ACTION", "SOURCE", "DETAILS"}, rows)
	if page.Total > len(page.Entries) {
		fmt.Printf("\n%d of %d entries; use --limit or narrow the filters for more\n", len(page.Entries), page.Total)
	}
}

const auditHelp = `usage: nurproxy audit [flags]

Lists what happened, newest first.

examples:
  nurproxy audit --problems --since 24h
  nurproxy audit --entity app1.example.com
  nurproxy audit --entity edge2 --since 7d

The orchestrator address comes from --url or NP_API_URL.
  nurproxy audit --q token --since 7d
`

// auditQuery builds the audit-log request path from the command's flags.
func auditQuery(entityType, entity, q, since, until, source string, problems bool, limit int, now time.Time) (string, error) {
	v := url.Values{}
	putQuery(v, "entity_type", entityType)
	putQuery(v, "entity_id", entity)
	putQuery(v, "q", q)
	putQuery(v, "source", source)
	if problems {
		v.Set("result", "error")
	}
	for _, p := range []struct{ name, value string }{{"since", since}, {"until", until}} {
		if p.value == "" {
			continue
		}
		t, err := parseWhen(p.value, now)
		if err != nil {
			return "", fmt.Errorf("--%s: %v", p.name, err)
		}
		v.Set(p.name, t.UTC().Format(time.RFC3339))
	}
	if limit < 1 || limit > 1000 {
		return "", fmt.Errorf("--limit must be between 1 and 1000")
	}
	v.Set("limit", strconv.Itoa(limit))
	return "/api/v1/audit-log?" + v.Encode(), nil
}

// auditCandidate is one object an --entity reference may name.
type auditCandidate struct {
	Type, ID, Name string
}

// auditObjects lists the objects of one type with their IDs and names.
type auditObjects interface {
	objects(entityType string) []auditCandidate
}

// auditLookup reads the objects --entity can name from the API. A type that
// fails to load contributes no candidates.
type auditLookup struct{ c *client }

func (l auditLookup) objects(entityType string) []auditCandidate {
	var out []auditCandidate
	switch entityType {
	case "agent":
		var agents []models.Agent
		if l.c.getInto("/api/v1/agents", &agents) == nil {
			for _, a := range agents {
				out = append(out, auditCandidate{"agent", a.ID, a.Name}, auditCandidate{"agent", a.ID, a.FQDN})
			}
		}
	case "domain":
		var domains []models.Domain
		if l.c.getInto("/api/v1/domains", &domains) == nil {
			zones := zoneNames(l.c)
			for _, d := range domains {
				id := strconv.FormatInt(d.ID, 10)
				name := d.Subdomain
				if zn := zones[d.ZoneID]; zn != "" {
					name = d.FQDN(zn)
				}
				out = append(out, auditCandidate{"domain", id, name})
			}
		}
	case "server":
		for id, name := range serverNames(l.c) {
			out = append(out, auditCandidate{"server", id, name})
		}
	case "zone":
		for id, name := range zoneNames(l.c) {
			out = append(out, auditCandidate{"zone", id, name})
		}
	case "provider":
		var providers []models.Provider
		if l.c.getInto("/api/v1/providers", &providers) == nil {
			for _, p := range providers {
				out = append(out, auditCandidate{"provider", p.ID, p.Name})
			}
		}
	}
	return out
}

// auditEntityTypes are the object types --entity resolves names for.
// Certificates are logged under their host, which already is the ID.
var auditEntityTypes = []string{"agent", "domain", "server", "zone", "provider"}

// resolveAuditEntity turns an --entity reference into the type and ID the
// audit log is keyed by. An exact ID wins over a name; a name or FQDN that
// matches objects of several types is an error naming them, so the operator
// can add --type. A reference that matches nothing is passed on unchanged:
// it may be a certificate host or the ID of a deleted object.
func resolveAuditEntity(l auditObjects, entityType, ref string) (string, string, error) {
	types := auditEntityTypes
	if entityType != "" {
		types = nil
		for _, t := range splitCSV(entityType) {
			if slices.Contains(auditEntityTypes, t) {
				types = append(types, t)
			}
		}
	}
	var byID, byName []auditCandidate
	for _, t := range types {
		for _, o := range l.objects(t) {
			switch {
			case o.ID == ref:
				byID = appendCandidate(byID, o)
			case o.Name != "" && strings.EqualFold(o.Name, ref):
				byName = appendCandidate(byName, o)
			}
		}
	}
	matches := byID
	if len(matches) == 0 {
		matches = byName
	}
	switch len(matches) {
	case 0:
		return entityType, ref, nil
	case 1:
		return matches[0].Type, matches[0].ID, nil
	}
	names := make([]string, len(matches))
	sameType := true
	for i, m := range matches {
		names[i] = m.Type + " " + m.ID
		sameType = sameType && m.Type == matches[0].Type
	}
	hint := "add --type"
	if sameType {
		hint = "use the ID"
	}
	return "", "", fmt.Errorf("%q matches %s; %s", ref, strings.Join(names, " and "), hint)
}

// appendCandidate adds o unless the same object is already listed (an agent
// whose name equals its FQDN, for example).
func appendCandidate(list []auditCandidate, o auditCandidate) []auditCandidate {
	for _, c := range list {
		if c.Type == o.Type && c.ID == o.ID {
			return list
		}
	}
	return append(list, o)
}

// parseWhen reads an RFC 3339 time or an age ("90m", "24h", "7d") counted back
// from now.
func parseWhen(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err == nil && n >= 0 {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor an age like 24h or 7d", s)
}

func auditSubject(e models.AuditLogEntry) string {
	name := e.EntityName
	if name == "" {
		name = e.EntityID
	}
	if e.EntityType == "" {
		return dash(name)
	}
	if name == "" {
		return e.EntityType
	}
	return e.EntityType + " " + name
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return dash(s)
}

// --- cert ----------------------------------------------------------------

// certInfo mirrors the API's CertificateInfo (GET /api/v1/certificates).
type certInfo struct {
	Host          string   `json:"host"`
	DomainIDs     []int64  `json:"domain_ids"`
	Domains       []string `json:"domains"`
	IsWildcard    bool     `json:"is_wildcard"`
	Source        string   `json:"source"`
	Issuer        string   `json:"issuer"`
	Staging       bool     `json:"staging"`
	ExpiresAt     string   `json:"expires_at"`
	RenewAfter    string   `json:"renew_after"`
	State         string   `json:"state"`
	SelfSigned    bool     `json:"self_signed"`
	KeepImported  bool     `json:"keep_imported"`
	LastError     string   `json:"last_error"`
	NextAttemptAt string   `json:"next_attempt_at"`
}

func cmdCert(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("cert list", rest, "", nil)
		raw, err := c.get("/api/v1/certificates")
		if err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(raw, "")
			return
		}
		var certs []certInfo
		if err := json.Unmarshal(raw, &certs); err != nil {
			fatalf("cert list: unexpected answer: %v", err)
		}
		if len(certs) == 0 {
			fmt.Println("no certificates")
			return
		}
		now := time.Now()
		rows := make([][]string, len(certs))
		for i, ct := range certs {
			rows[i] = certRow(ct, now)
		}
		printTable([]string{"HOST", "STATE", "EXPIRES", "SOURCE", "ISSUER", "DOMAINS", "LAST ERROR"}, rows)

	case "renew":
		var replace bool
		c, _, host := parseClient("cert renew", rest, "host", func(fs *flag.FlagSet) {
			fs.BoolVar(&replace, "replace", false, "Allow replacing an uploaded or adopted certificate with a Let's Encrypt one")
		})
		host = strings.ToLower(strings.TrimSpace(host))
		var certs []certInfo
		if err := c.getInto("/api/v1/certificates", &certs); err == nil && !c.asJSON {
			if note := renewNote(certs, host, replace, time.Now()); note != "" {
				fmt.Fprintln(os.Stderr, note)
			}
		}
		raw, err := c.do(http.MethodPost, "/api/v1/certificates/renew", map[string]any{"host": host, "replace_imported": replace})
		var conflict *apiStatusError
		if errors.As(err, &conflict) && conflict.Status == http.StatusConflict && !c.asJSON {
			fatalf("%s", renewConflict(conflict.Body, host))
		}
		if err != nil {
			fatalf("%v", err)
		}
		msg := "certificate renewed: " + host
		if gjson(raw, "done") == "false" {
			msg = "renewal of " + host + " is still running; check with: nurproxy cert list"
		}
		c.emit(raw, msg)

	case "reissue-staging":
		c, _, _ := parseClient("cert reissue-staging", rest, "", nil)
		raw, err := c.do(http.MethodPost, "/api/v1/certificates/reissue-staging", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "staging certificates queued for re-issue: "+gjson(raw, "count"))

	case "download":
		var withKey bool
		var out string
		c, _, host := parseClient("cert download", rest, "host", func(fs *flag.FlagSet) {
			fs.BoolVar(&withKey, "private-key", false, "Download the private key instead of the certificate chain (the download is logged; --key is the API key)")
			fs.StringVar(&out, "out", "", "File to write (default: <host>-fullchain.pem or <host>-privkey.pem in the current directory; - for stdout)")
		})
		ct := findCert(c, host)
		part := "fullchain"
		if withKey {
			part = "key"
		}
		data, hdr, err := c.doHeader(http.MethodGet, fmt.Sprintf("/api/v1/domains/%d/certificate/download?part=%s", ct.DomainIDs[0], part), nil)
		if err != nil {
			fatalf("%v", err)
		}
		if out == "" {
			out = downloadName(hdr.Get("Content-Disposition"), ct.Host, part)
		}
		writeDownload("cert download", out, data)

	case "export":
		var asZip, withKey bool
		var out string
		c, _, host := parseClient("cert export", rest, "host", func(fs *flag.FlagSet) {
			fs.BoolVar(&asZip, "zip", false, "Export as a ZIP of cert.pem, chain.pem and fullchain.pem (the only format so far)")
			fs.BoolVar(&withKey, "private-key", false, "Also put privkey.pem into the archive (the export is logged; --key is the API key)")
			fs.StringVar(&out, "out", "", "File to write (default: <host>-certificate.zip in the current directory; - for stdout)")
		})
		if !asZip {
			fatalf("cert export: choose a format: --zip")
		}
		ct := findCert(c, host)
		data, hdr, err := c.doHeader(http.MethodPost, fmt.Sprintf("/api/v1/domains/%d/certificate/export", ct.DomainIDs[0]),
			map[string]any{"format": "zip", "include_key": withKey})
		if err != nil {
			fatalf("%v", err)
		}
		if out == "" {
			out = downloadName(hdr.Get("Content-Disposition"), ct.Host, "zip")
		}
		writeDownload("cert export", out, data)

	case "keep":
		var off bool
		c, _, host := parseClient("cert keep", rest, "host", func(fs *flag.FlagSet) {
			fs.BoolVar(&off, "off", false, "Stop keeping it: automatic renewal may replace it with a Let's Encrypt certificate again")
		})
		ct := findCert(c, host)
		raw, err := c.do(http.MethodPut, fmt.Sprintf("/api/v1/domains/%d/certificate/keep", ct.DomainIDs[0]), map[string]bool{"keep": !off})
		if err != nil {
			fatalf("%v", err)
		}
		msg := "kept: automatic renewal will not replace the certificate for " + ct.Host + "; upload the next one before it expires"
		if off {
			msg = "released: Let's Encrypt replaces the certificate for " + ct.Host + " when it nears expiry"
		}
		c.emit(raw, msg)

	default:
		usage("cert", "list", "renew <host> [--replace]   order a new certificate now",
			"download <host> [--private-key] [--out FILE]   save the certificate chain (or the private key)",
			"export <host> --zip [--private-key] [--out FILE]   save cert, chain and fullchain (and the key) as one ZIP",
			"keep <host> [--off]   keep an uploaded certificate instead of replacing it with Let's Encrypt",
			"reissue-staging   replace Let's Encrypt staging certificates with trusted ones")
	}
}

// findCert looks up the certificate for host (case-insensitive) in GET
// /certificates; it exits when there is none or no domain uses it.
func findCert(c *client, host string) certInfo {
	host = strings.ToLower(strings.TrimSpace(host))
	var certs []certInfo
	if err := c.getInto("/api/v1/certificates", &certs); err != nil {
		fatalf("%v", err)
	}
	for _, ct := range certs {
		if ct.Host == host {
			if len(ct.DomainIDs) == 0 {
				fatalf("no domain uses the certificate for %s", host)
			}
			return ct
		}
	}
	fatalf("no certificate for %s (see: nurproxy cert list)", host)
	return certInfo{}
}

// downloadName takes the file name from a Content-Disposition header and
// falls back to <host>-<part>.pem. Only the base name is used, so a header
// can never point the file outside the current directory.
func downloadName(disposition, host, part string) string {
	if _, params, err := mime.ParseMediaType(disposition); err == nil {
		if name := filepath.Base(params["filename"]); name != "" && name != "." && name != "/" && name != ".." {
			return name
		}
	}
	base := strings.ReplaceAll(host, "*", "_wildcard")
	switch part {
	case "zip":
		return base + "-certificate.zip"
	case "key":
		part = "privkey"
	}
	return base + "-" + part + ".pem"
}

// writeDownload saves data to out ("-" is stdout), readable only by the user.
// It never overwrites an existing file, least of all a key.
func writeDownload(cmd, out string, data []byte) {
	if out == "-" {
		_, _ = os.Stdout.Write(data)
		return
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatalf("%s: %v", cmd, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		fatalf("%s: %v", cmd, err)
	}
	if err := f.Close(); err != nil {
		fatalf("%s: %v", cmd, err)
	}
	fmt.Println("wrote " + out)
}

// certSource names where a certificate came from, for the SOURCE column.
func certSource(ct certInfo) string {
	src := ct.Source
	switch ct.Source {
	case "acme", "":
		src = "acme"
		if ct.Staging {
			src = "acme staging"
		}
	case "imported":
		src = "uploaded"
	case "dryrun":
		src = "dry-run"
	}
	if ct.KeepImported {
		src += ", kept"
	}
	return src
}

// renewNote warns before renewing a certificate that is not due yet: every
// order counts against the CA's duplicate-certificate limit. Dry-run
// certificates never reach the CA, and an upload is refused without replace
// anyway, so neither gets the note.
func renewNote(certs []certInfo, host string, replace bool, now time.Time) string {
	for _, ct := range certs {
		if ct.Host != host {
			continue
		}
		imported := ct.Source == "imported" || ct.Source == "adopted"
		if ct.Source == "dryrun" || (imported && !replace) {
			return ""
		}
		renew, err := time.Parse(time.RFC3339, ct.RenewAfter)
		if err != nil || !renew.After(now) || ct.State != "valid" {
			return ""
		}
		exp, err := time.Parse(time.RFC3339, ct.ExpiresAt)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("note: %s is valid for %d more days; renewing early counts against Let's Encrypt's limit of 5 identical certificates per week",
			host, int(exp.Sub(now).Hours()/24))
	}
	return ""
}

// renewConflict renders the 409 of POST /certificates/renew.
func renewConflict(body []byte, host string) string {
	var resp struct {
		Error         string `json:"error"`
		Code          string `json:"code"`
		NextAttemptAt string `json:"next_attempt_at"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return strings.TrimSpace(string(body))
	}
	switch {
	case resp.Code == "imported":
		return fmt.Sprintf("the certificate for %s was uploaded or adopted; renewing replaces it with a Let's Encrypt certificate\nto do that: nurproxy cert renew --replace %s", host, host)
	case resp.NextAttemptAt != "":
		if t, err := time.Parse(time.RFC3339, resp.NextAttemptAt); err == nil {
			return fmt.Sprintf("rate limited by the certificate authority; NurProxy tries again at %s", t.Local().Format("2006-01-02 15:04"))
		}
	}
	return resp.Error
}

func certRow(ct certInfo, now time.Time) []string {
	expires := "-"
	if t, err := time.Parse(time.RFC3339, ct.ExpiresAt); err == nil {
		days := int(t.Sub(now).Hours() / 24)
		switch {
		case t.Before(now):
			expires = t.Local().Format("2006-01-02") + " (expired)"
		default:
			expires = fmt.Sprintf("%s (in %d d)", t.Local().Format("2006-01-02"), days)
		}
	}
	issuer := dash(ct.Issuer)
	if ct.Staging || ct.SelfSigned {
		issuer += " (untrusted)"
	}
	state := dash(ct.State)
	if t, err := time.Parse(time.RFC3339, ct.NextAttemptAt); err == nil && t.After(now) {
		state += ", next try " + t.Local().Format("15:04")
	}
	return []string{ct.Host, state, expires, certSource(ct), issuer, dash(strings.Join(ct.Domains, ", ")), truncate(ct.LastError, 60)}
}

// --- auth status / reset-password ---------------------------------------

// authStatus checks the given credentials against the orchestrator: with a key
// or password it makes one authenticated request, so "authenticated" says
// whether these credentials work, not whether a browser cookie exists.
func authStatus(c *client) (map[string]any, error) {
	raw, err := c.postNoAuthGet("/api/v1/auth/status")
	if err != nil {
		return nil, err
	}
	var st struct {
		SetupRequired bool `json:"setup_required"`
	}
	_ = json.Unmarshal(raw, &st)
	out := map[string]any{"setup_required": st.SetupRequired, "authenticated": false}
	method := ""
	switch {
	case c.apiKey != "":
		method = "api key"
	case c.password != "":
		method = "password"
	}
	if method == "" || st.SetupRequired {
		return out, nil
	}
	out["method"] = method
	// Any endpoint behind the login proves the credential. An orchestrator
	// without named keys (0.6 and older) only has the single-key endpoint.
	_, err = c.get("/api/v1/api-keys")
	if isHTTPStatus(err, http.StatusNotFound) {
		_, err = c.get(legacyAPIKeyPath)
	}
	if err != nil {
		out["error"] = err.Error()
		return out, nil
	}
	out["authenticated"] = true
	return out, nil
}

func printAuthStatus(c *client, st map[string]any) {
	if c.asJSON {
		c.emit(mustJSON(st), "")
		return
	}
	switch {
	case st["setup_required"] == true:
		fmt.Println("no admin password set yet: run nurproxy auth setup --password <pw>, or open the dashboard")
	case st["method"] == nil:
		fmt.Println("orchestrator reachable; pass --key or --password (or NP_API_KEY / NP_API_PASSWORD) to check them")
	case st["authenticated"] == true:
		fmt.Printf("authenticated with %s\n", st["method"])
	default:
		fmt.Printf("not authenticated with %s: %v\n", st["method"], st["error"])
		os.Exit(1)
	}
}

// cmdResetPassword sets a new admin password directly in the database. It is
// the way back in after a forgotten password, so it needs file access on the
// orchestrator host instead of credentials. Every session is signed out.
//
//	nurproxy auth reset-password [--data-dir DIR] [--password-stdin | --password NEW]
func cmdResetPassword(args []string) {
	fs := flag.NewFlagSet("auth reset-password", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory (default: $NP_DATA_DIR or ./data)")
	password := fs.String("password", "", "New password. Avoid it: the password shows up in the process list and shell history. Use --password-stdin or the prompt instead")
	fromStdin := fs.Bool("password-stdin", false, "Read the new password from the first line of stdin")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("auth reset-password: %v", err)
	}
	pw, err := resetPasswordInput(*password, *fromStdin, os.Stdin, os.Stderr)
	if err != nil {
		fatalf("auth reset-password: %v", err)
	}
	path := filepath.Join(resolveDataDir(*dataDir), dbFileName)
	if err := resetAdminPassword(path, pw, time.Now()); err != nil {
		fatalf("auth reset-password: %v", err)
	}
	fmt.Println("admin password changed; every session was signed out. Sign in with the new password.")
}

// resetPasswordInput picks the new password: from --password (with a warning
// on out), from the first line of in with --password-stdin, else from a
// prompt on in.
func resetPasswordInput(flagValue string, fromStdin bool, in *os.File, out io.Writer) (string, error) {
	switch {
	case fromStdin && flagValue != "":
		return "", errors.New("use either --password or --password-stdin, not both")
	case fromStdin:
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("reading the password from stdin: %w", err)
		}
		pw := strings.TrimRight(line, "\r\n")
		if pw == "" {
			return "", errors.New("no password on stdin")
		}
		return pw, nil
	case flagValue != "":
		_, _ = fmt.Fprintln(out, "warning: --password leaves the password in the process list and shell history; prefer --password-stdin or the prompt")
		return flagValue, nil
	default:
		return promptNewPassword(in, out)
	}
}

// errNoAdmin means the install never finished setup, so there is nothing to
// reset.
var errNoAdmin = errors.New("no admin password is set yet; open the dashboard (or run nurproxy auth setup) to create one")

// resetAdminPassword stores a new admin password hash in the database at
// dbPath, ends every session (session_version + 1) and writes an audit entry.
// It works on the raw settings table and never runs migrations, so it is safe
// against a database from a newer or older NurProxy and while the
// orchestrator is running.
func resetAdminPassword(dbPath, password string, now time.Time) error {
	if len(password) < 8 {
		return errors.New("the password must be at least 8 characters")
	}
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no database at %s (is --data-dir right?): %w", dbPath, err)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return fmt.Errorf("hashing password: %w", err)
	}
	conn, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer conn.Close()

	var existing string
	err = conn.QueryRow(`SELECT value FROM settings WHERE key = 'admin_password_hash'`).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && existing == "") {
		return errNoAdmin
	}
	if err != nil {
		return fmt.Errorf("reading settings (is this a NurProxy database?): %w", err)
	}

	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stamp := now.UTC().Format(time.RFC3339)
	if _, err := tx.Exec(`UPDATE settings SET value = ?, updated_at = ? WHERE key = 'admin_password_hash'`, hash, stamp); err != nil {
		return fmt.Errorf("saving password: %w", err)
	}
	var version string
	_ = tx.QueryRow(`SELECT value FROM settings WHERE key = 'session_version'`).Scan(&version)
	n, _ := strconv.Atoi(version)
	if _, err := tx.Exec(`INSERT INTO settings (key, value, updated_at) VALUES ('session_version', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, strconv.Itoa(n+1), stamp); err != nil {
		return fmt.Errorf("signing out sessions: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO audit_log (entity_type, entity_id, action, actor, source, details, created_at)
		VALUES ('system', 'admin', 'reset_password', 'cli', 'system', 'admin password reset on the orchestrator host; all sessions signed out', ?)`, stamp); err != nil {
		return fmt.Errorf("writing audit entry: %w", err)
	}
	return tx.Commit()
}

// promptNewPassword asks for the new password twice. On a terminal the input
// is hidden; piped input is read line by line.
func promptNewPassword(in *os.File, out io.Writer) (string, error) {
	hide := exec.Command("stty", "-echo")
	hide.Stdin = in
	if hide.Run() == nil {
		defer func() {
			show := exec.Command("stty", "echo")
			show.Stdin = in
			_ = show.Run()
		}()
	}
	r := bufio.NewReader(in)
	read := func(prompt string) (string, error) {
		_, _ = fmt.Fprint(out, prompt)
		line, err := r.ReadString('\n')
		_, _ = fmt.Fprintln(out)
		if err != nil && line == "" {
			return "", errors.New("no password given")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	first, err := read("New admin password: ")
	if err != nil {
		return "", err
	}
	second, err := read("Repeat it: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two passwords differ")
	}
	return first, nil
}

// --- server delete -------------------------------------------------------

// serverDeleteConflict renders the 409 of DELETE /servers/{id}: why the
// server can't go, which domains hold it, and whether --cascade helps.
func serverDeleteConflict(body []byte, id string) string {
	var resp struct {
		Error      string  `json:"error"`
		Reason     string  `json:"reason"`
		Cascade    bool    `json:"cascade"`
		Refs       []ref   `json:"refs"`
		BackupRefs []ref   `json:"backup_refs"`
		BackupIDs  []int64 `json:"backup_domains"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Error == "" {
		return strings.TrimSpace(string(body))
	}
	var b strings.Builder
	b.WriteString(resp.Error)
	label := "  domain"
	if resp.Reason == "path_routes" {
		label = "  path route on"
	}
	for _, r := range resp.Refs {
		fmt.Fprintf(&b, "\n%s %s (id %d)", label, r.Name, r.ID)
	}
	for _, r := range resp.BackupRefs {
		fmt.Fprintf(&b, "\n  backup for %s (id %d)", r.Name, r.ID)
	}
	if len(resp.BackupRefs) == 0 {
		for _, id := range resp.BackupIDs {
			fmt.Fprintf(&b, "\n  backup for domain id %d", id)
		}
	}
	if resp.Cascade {
		fmt.Fprintf(&b, "\nto delete those domains too: nurproxy server delete --cascade %s", id)
	}
	return b.String()
}

type ref struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// --- domain list ---------------------------------------------------------

// serverNames maps server IDs to "name (address)" for the domain list. It
// reads every agent's servers; a failure leaves the IDs in place.
func serverNames(c *client) map[string]string {
	names := map[string]string{}
	var agents []models.Agent
	if c.getInto("/api/v1/agents", &agents) != nil {
		return names
	}
	for _, a := range agents {
		if a.Status == models.AgentStatusPending {
			continue
		}
		var servers []models.Server
		if c.getInto("/api/v1/agents/"+a.ID+"/servers", &servers) != nil {
			continue
		}
		for _, s := range servers {
			names[s.ID] = s.Name
		}
	}
	return names
}

// zoneNames maps zone IDs to their names, for full domain names in lists.
func zoneNames(c *client) map[string]string {
	names := map[string]string{}
	var zones []models.Zone
	if c.getInto("/api/v1/zones", &zones) == nil {
		for _, z := range zones {
			names[z.ID] = z.Name
		}
	}
	return names
}
