package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// The management CLI is a thin REST client over the orchestrator's /api/v1
// surface. It exists so the headless build (no embedded dashboard) is usable
// standalone: every operation the dashboard performs is reachable here.
//
// Auth resolves in this order:
//   - NP_API_KEY / --key  → Authorization: Bearer <key>
//   - NP_API_PASSWORD / --password → login first, then ride the session cookie
//
// The password path exists for bootstrapping a fresh headless install, where
// there is no dashboard to mint the first API key: `nurproxy auth setup` then
// `nurproxy apikey create` gets you a key with nothing but the binary.

// cliGroups maps each management subcommand group to its handler. The help
// test walks this map, so a group registered here is covered automatically.
var cliGroups = map[string]func([]string){
	"provider":  cmdProvider,
	"zone":      cmdZone,
	"agent":     cmdAgent,
	"server":    cmdServer,
	"discovery": cmdDiscovery,
	"domain":    cmdDomain,
	"apikey":    cmdAPIKey,
	"auth":      cmdAuth,
	"audit":     cmdAudit,
	"cert":      cmdCert,
	"config":    cmdConfig,
	"settings":  cmdSettings,
}

// runCLI dispatches a management subcommand. It returns false if name is not a
// CLI subcommand, letting main() fall through to running the server.
func runCLI(name string, args []string) bool {
	cmd, ok := cliGroups[name]
	if !ok {
		return false
	}
	cmd(args)
	return true
}

// client talks to the orchestrator REST API.
type client struct {
	baseURL  string
	apiKey   string
	password string
	cookie   string // session cookie value, populated lazily via login
	asJSON   bool
	http     *http.Client
}

// registerClientFlags adds the auth/output flags shared by every subcommand to
// fs. The key and password flags have no default: a default is printed in the
// usage text, and the usage is printed on every flag error, so secrets from
// the environment are read only after parsing (see clientFromFlags).
func registerClientFlags(fs *flag.FlagSet) (*string, *string, *string, *bool) {
	url := fs.String("url", "", "Orchestrator base URL (or NP_API_URL; default http://localhost:8080)")
	key := fs.String("key", "", "Admin API key "+envHint("NP_API_KEY"))
	pass := fs.String("password", "", "Admin password for login-based auth "+envHint("NP_API_PASSWORD"))
	asJSON := fs.Bool("json", false, "Output raw JSON instead of a table")
	return url, key, pass, asJSON
}

// envHint names the environment variable a flag falls back to and says
// whether it is set, never its value.
func envHint(name string) string {
	if os.Getenv(name) != "" {
		return "(or " + name + ", set)"
	}
	return "(or " + name + ")"
}

// clientFromFlags builds the client from parsed flags, falling back to
// NP_API_URL, NP_API_KEY and NP_API_PASSWORD for flags left empty.
func clientFromFlags(url, key, pass string, asJSON bool) *client {
	if url == "" {
		url = envOr("NP_API_URL", "http://localhost:8080")
	}
	if key == "" {
		key = os.Getenv("NP_API_KEY")
	}
	if pass == "" {
		pass = os.Getenv("NP_API_PASSWORD")
	}
	return newClient(url, key, pass, asJSON)
}

func newClient(url, key, pass string, asJSON bool) *client {
	return &client{
		baseURL:  strings.TrimRight(url, "/"),
		apiKey:   key,
		password: pass,
		asJSON:   asJSON,
		http:     &http.Client{Timeout: 30 * time.Second},
	}
}

// ensureAuth makes sure the client has a usable credential. With an API key
// there is nothing to do; with only a password it logs in once and caches the
// session cookie for subsequent requests.
func (c *client) ensureAuth() error {
	if c.apiKey != "" || c.cookie != "" {
		return nil
	}
	if c.password == "" {
		return fmt.Errorf("no credentials: set NP_API_KEY (or --key), or NP_API_PASSWORD (or --password)")
	}
	return c.login(c.password)
}

// login exchanges the admin password for a session cookie.
func (c *client) login(password string) error {
	body, _ := json.Marshal(map[string]string{"password": password})
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("login failed: %s", apiError(resp))
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "nurproxy_session" {
			c.cookie = ck.Value
			return nil
		}
	}
	return fmt.Errorf("login succeeded but no session cookie returned")
}

// do performs an authenticated request and returns the decoded response body.
// A non-2xx status is turned into an error carrying the API's message.
func (c *client) do(method, path string, body interface{}) ([]byte, error) {
	data, _, err := c.doHeader(method, path, body)
	return data, err
}

// doHeader is do that also returns the response headers, for downloads that
// name their file in Content-Disposition.
func (c *client) doHeader(method, path string, body interface{}) ([]byte, http.Header, error) {
	if err := c.ensureAuth(); err != nil {
		return nil, nil, err
	}

	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		reader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	} else if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "nurproxy_session", Value: c.cookie})
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, resp.Header, &apiStatusError{
			Status: resp.StatusCode,
			Body:   data,
			msg:    fmt.Sprintf("%s %s: %s", method, path, apiErrorBytes(resp.StatusCode, data)),
		}
	}
	return data, resp.Header, nil
}

// apiStatusError is a non-2xx answer from the API. Error() is the short
// message; Body keeps the full JSON for commands that print more of it (the
// domains blocking a server delete, for example).
type apiStatusError struct {
	Status int
	Body   []byte
	msg    string
}

func (e *apiStatusError) Error() string { return e.msg }

func (c *client) get(path string) ([]byte, error) { return c.do(http.MethodGet, path, nil) }
func (c *client) del(path string) ([]byte, error) { return c.do(http.MethodDelete, path, nil) }

// getInto GETs path and unmarshals the JSON body into v.
func (c *client) getInto(path string, v interface{}) error {
	data, err := c.get(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// emit prints a successful response: raw JSON when --json is set, otherwise the
// caller-supplied human message.
func (c *client) emit(raw []byte, human string) {
	if c.asJSON {
		fmt.Println(strings.TrimSpace(string(raw)))
		return
	}
	fmt.Println(human)
}

// --- small helpers -------------------------------------------------------

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// apiError extracts the {"error": "..."} message from a response, falling back
// to the status text.
func apiError(resp *http.Response) string {
	data, _ := io.ReadAll(resp.Body)
	return apiErrorBytes(resp.StatusCode, data)
}

func apiErrorBytes(status int, data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		return e.Error
	}
	if len(data) > 0 {
		return fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	return fmt.Sprintf("HTTP %d", status)
}

// printTable renders rows under headers using aligned columns.
func printTable(headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, row := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	_ = tw.Flush()
}

// fatalf prints an error to stderr and exits non-zero.
func fatalf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

// dnsCell names who owns a domain's DNS record: "managed" (NurProxy created
// or took it over and deletes it with the domain), "adopted" (an existing
// record NurProxy uses but leaves in place), "operator" for a cert-only domain,
// or "none" while it has no record. An apex domain on a DNS provider without
// CNAME flattening has A/AAAA records instead of the CNAME: managed only when
// NurProxy created all of them, as the dashboard counts it.
func dnsCell(d models.Domain) string {
	switch {
	case d.CertOnly:
		return "operator"
	case d.DNSRecordID != "":
		if d.DNSManaged {
			return "managed"
		}
		return "adopted"
	case len(d.ApexRecords) == 0:
		return "none"
	}
	for _, rec := range d.ApexRecords {
		if !rec.Managed {
			return "adopted"
		}
	}
	return "managed"
}

// dnsRecordIDCell lists the domain's record ids: the CNAME's, or an apex
// domain's A/AAAA records as "TYPE id".
func dnsRecordIDCell(d models.Domain) string {
	if d.DNSRecordID != "" || len(d.ApexRecords) == 0 {
		return dash(d.DNSRecordID)
	}
	parts := make([]string, len(d.ApexRecords))
	for i, rec := range d.ApexRecords {
		parts[i] = rec.Type + " " + rec.RecordID
	}
	return strings.Join(parts, ", ")
}

// takeoverText renders a DNS takeover response (or its dry run) for humans:
// the summary and every record at the name that is (or would be) deleted.
func takeoverText(raw []byte, dryRun bool, domainID string) string {
	var resp struct {
		Message string                 `json:"message"`
		Plan    models.DNSTakeoverPlan `json:"plan"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return strings.TrimSpace(string(raw))
	}
	var b strings.Builder
	if dryRun {
		b.WriteString("dry run, nothing changed: ")
	}
	b.WriteString(resp.Message)
	for _, rec := range resp.Plan.Delete {
		proxied := ""
		if rec.Proxied {
			proxied = " (proxied)"
		}
		fmt.Fprintf(&b, "\n  delete %s %s -> %s%s [%s]", rec.Type, rec.Name, rec.Content, proxied, rec.ID)
	}
	if dryRun {
		ids := make([]string, len(resp.Plan.Delete))
		for i, rec := range resp.Plan.Delete {
			ids[i] = rec.ID
		}
		expect := strings.Join(ids, ",")
		if expect == "" {
			expect = "none"
		}
		fmt.Fprintf(&b, "\nto take over exactly this: nurproxy domain dns-takeover --expect-delete %s %s", expect, domainID)
	}
	return b.String()
}

// expectDeleteIDs turns the --expect-delete flag into the record ids for the
// takeover request; set is false when the flag was not given. "none" means
// the preview listed no records.
func expectDeleteIDs(fs *flag.FlagSet, value string) (ids []string, set bool) {
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expect-delete" {
			set = true
		}
	})
	if !set {
		return nil, false
	}
	ids = []string{}
	if strings.TrimSpace(value) == "none" {
		return ids, true
	}
	for _, id := range strings.Split(value, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, true
}

// dash renders empty strings as a placeholder for table cells.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
