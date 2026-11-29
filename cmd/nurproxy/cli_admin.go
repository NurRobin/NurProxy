package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
		fs.StringVar(&entity, "entity", "", "Only this object (its ID, e.g. a domain ID or agent ID)")
		fs.BoolVar(&problems, "problems", false, "Only failures and warnings")
		fs.StringVar(&q, "q", "", "Search action and details")
		fs.StringVar(&since, "since", "", "From this time: RFC 3339, or an age like 30m, 24h, 7d")
		fs.StringVar(&until, "until", "", "Up to this time: RFC 3339, or an age like 1h")
		fs.StringVar(&source, "source", "", "Only this channel (ui, api, mcp, agent, system, dryrun)")
		fs.IntVar(&limit, "limit", 50, "How many entries (at most 1000)")
	})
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
  nurproxy audit --type domain --entity 3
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
	Domains       []string `json:"domains"`
	IsWildcard    bool     `json:"is_wildcard"`
	Source        string   `json:"source"`
	Issuer        string   `json:"issuer"`
	Staging       bool     `json:"staging"`
	ExpiresAt     string   `json:"expires_at"`
	State         string   `json:"state"`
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
		printTable([]string{"HOST", "STATE", "EXPIRES", "ISSUER", "DOMAINS", "LAST ERROR"}, rows)

	case "reissue-staging":
		c, _, _ := parseClient("cert reissue-staging", rest, "", nil)
		raw, err := c.do(http.MethodPost, "/api/v1/certificates/reissue-staging", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "staging certificates queued for re-issue: "+gjson(raw, "count"))

	default:
		usage("cert", "list", "reissue-staging   replace Let's Encrypt staging certificates with trusted ones")
	}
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
	if ct.Staging {
		issuer += " (staging, untrusted)"
	} else if ct.Source != "" && ct.Source != "acme" {
		issuer += " (" + ct.Source + ")"
	}
	state := dash(ct.State)
	if t, err := time.Parse(time.RFC3339, ct.NextAttemptAt); err == nil && t.After(now) {
		state += ", next try " + t.Local().Format("15:04")
	}
	return []string{ct.Host, state, expires, issuer, dash(strings.Join(ct.Domains, ", ")), truncate(ct.LastError, 60)}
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
	if _, err := c.get("/api/v1/api-key"); err != nil {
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
//	nurproxy auth reset-password [--data-dir DIR] [--password NEW]
func cmdResetPassword(args []string) {
	fs := flag.NewFlagSet("auth reset-password", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory (default: $NP_DATA_DIR or ./data)")
	password := fs.String("password", "", "New password (asked for when left out)")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("auth reset-password: %v", err)
	}
	pw := *password
	if pw == "" {
		var err error
		pw, err = promptNewPassword(os.Stdin, os.Stderr)
		if err != nil {
			fatalf("auth reset-password: %v", err)
		}
	}
	path := filepath.Join(resolveDataDir(*dataDir), dbFileName)
	if err := resetAdminPassword(path, pw, time.Now()); err != nil {
		fatalf("auth reset-password: %v", err)
	}
	fmt.Println("admin password changed; every session was signed out. Sign in with the new password.")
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
		fmt.Fprint(out, prompt)
		line, err := r.ReadString('\n')
		fmt.Fprintln(out)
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
		Error      string `json:"error"`
		Reason     string `json:"reason"`
		Cascade    bool   `json:"cascade"`
		Refs       []ref  `json:"refs"`
		BackupRefs []ref  `json:"backup_refs"`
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
