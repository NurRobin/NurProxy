package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// parseClient builds a FlagSet pre-seeded with the shared auth/output flags,
// lets the caller add command-specific flags via setup, parses args, and
// returns a ready client plus the parsed FlagSet (for fs.Visit). Flags may
// appear before or after positional arguments. positional names the single
// positional argument the command expects (e.g. "domain id"), or is empty
// when it takes none; a missing or unexpected positional is a fatal error, so
// a mistyped invocation never runs with half its flags silently ignored.
func parseClient(name string, args []string, positional string, setup func(*flag.FlagSet)) (*client, *flag.FlagSet, string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	u, k, p, j := registerClientFlags(fs)
	if setup != nil {
		setup(fs)
	}
	arg, err := parseArgs(fs, args, positional)
	if err != nil {
		fatalf("%s: %v", name, err)
	}
	return clientFromFlags(*u, *k, *p, *j), fs, arg
}

// parseClientArgs is parseClient for commands with several positional
// arguments, named in order by positionals; all of them are required.
func parseClientArgs(name string, args []string, positionals []string, setup func(*flag.FlagSet)) (*client, *flag.FlagSet, []string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	u, k, p, j := registerClientFlags(fs)
	if setup != nil {
		setup(fs)
	}
	pos, err := parseInterspersed(fs, args)
	if err == nil {
		err = checkPositionals(pos, positionals)
	}
	if err != nil {
		fatalf("%s: %v", name, err)
	}
	return clientFromFlags(*u, *k, *p, *j), fs, pos
}

// checkPositionals reports a missing or surplus positional argument.
func checkPositionals(pos, names []string) error {
	if len(pos) < len(names) {
		return fmt.Errorf("missing %s", names[len(pos)])
	}
	if len(pos) > len(names) {
		return fmt.Errorf("unexpected argument %q", pos[len(names)])
	}
	return nil
}

// flagSet reports whether the flag name was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// day shortens an RFC 3339 time from the API to its local date.
func day(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Local().Format("2006-01-02")
	}
	return s
}

// parseArgs parses args with interspersed flags and checks that exactly the
// expected positional argument (or none, when positional is empty) remains.
func parseArgs(fs *flag.FlagSet, args []string, positional string) (string, error) {
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return "", err
	}
	if positional == "" {
		if len(pos) > 0 {
			return "", fmt.Errorf("unexpected argument %q", pos[0])
		}
		return "", nil
	}
	if len(pos) == 0 || pos[0] == "" {
		return "", fmt.Errorf("missing %s", positional)
	}
	if len(pos) > 1 {
		return "", fmt.Errorf("unexpected argument %q (only one %s expected)", pos[1], positional)
	}
	return pos[0], nil
}

// parseInterspersed parses flags that may appear anywhere among positional
// arguments. The standard flag package stops at the first non-flag argument,
// so parsing is resumed after each positional. A "--" ends flag parsing and
// everything after it is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		consumed := len(args) - len(rest)
		if consumed > 0 && args[consumed-1] == "--" {
			return append(positionals, rest...), nil
		}
		if len(rest) == 0 {
			return positionals, nil
		}
		positionals = append(positionals, rest[0])
		args = rest[1:]
	}
}

// --- provider ------------------------------------------------------------

func cmdProvider(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("provider list", rest, "", nil)
		var provs []models.Provider
		if err := c.getInto("/api/v1/providers", &provs); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(provs), "")
			return
		}
		rows := make([][]string, len(provs))
		for i, p := range provs {
			rows[i] = []string{p.ID, p.Type, p.Name, boolStr(p.IsDefault)}
		}
		printTable([]string{"ID", "TYPE", "NAME", "DEFAULT"}, rows)

	case "add":
		var typ, name, config, configFile string
		c, _, _ := parseClient("provider add", rest, "", func(fs *flag.FlagSet) {
			fs.StringVar(&typ, "type", "", "Provider type (e.g. cloudflare)")
			fs.StringVar(&name, "name", "", "Display name")
			fs.StringVar(&config, "config", "", "Provider config as JSON")
			fs.StringVar(&configFile, "config-file", "", "Path to a JSON config file (or - for stdin)")
		})
		if typ == "" || name == "" {
			fatalf("--type and --name are required")
		}
		cfg := readConfigArg(config, configFile)
		raw, err := c.do(http.MethodPost, "/api/v1/providers", map[string]interface{}{
			"type": typ, "name": name, "config": json.RawMessage(cfg),
		})
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "provider created: "+gjson(raw, "id"))

	case "update":
		var name, config, configFile string
		c, fs, id := parseClient("provider update", rest, "provider id", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "New display name")
			fs.StringVar(&config, "config", "", "New provider config as JSON (e.g. a rotated token); checked before it is saved")
			fs.StringVar(&configFile, "config-file", "", "Path to a JSON config file (or - for stdin)")
		})
		body := map[string]interface{}{}
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "name" {
				body["name"] = name
			}
		})
		if config != "" || configFile != "" {
			body["config"] = json.RawMessage(readConfigArg(config, configFile))
		}
		if len(body) == 0 {
			fatalf("provider update: nothing to change (use --name and/or --config)")
		}
		raw, err := c.do(http.MethodPut, "/api/v1/providers/"+id, body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "provider updated: "+id)

	case "delete":
		c, _, id := parseClient("provider delete", rest, "provider id", nil)
		raw, err := c.del("/api/v1/providers/" + id)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "provider deleted: "+id)

	case "zones":
		var available bool
		c, _, id := parseClient("provider zones", rest, "provider id", func(fs *flag.FlagSet) {
			fs.BoolVar(&available, "available", false, "Ask the provider which zones its credentials can manage, with their IDs")
		})
		if available {
			raw, zones, err := availableZones(c, id)
			if err != nil {
				fatalf("%v", err)
			}
			if c.asJSON {
				c.emit(raw, "")
				return
			}
			rows := make([][]string, len(zones))
			for i, z := range zones {
				rows[i] = []string{z.ID, z.Name, boolStr(z.Added)}
			}
			printTable([]string{"EXTERNAL_ID", "NAME", "ADDED"}, rows)
			return
		}
		var zones []models.Zone
		if err := c.getInto("/api/v1/providers/"+id+"/zones", &zones); err != nil {
			fatalf("%v", err)
		}
		printZones(c, zones)

	default:
		usage("provider", "list", "add", "update <id> [--name] [--config]", "delete <id>", "zones <id> [--available]")
	}
}

// findAgent picks one agent by exact ID, then by name or FQDN
// (case-insensitive). An ambiguous name is an error rather than a guess.
func findAgent(agents []models.Agent, ref string) (models.Agent, error) {
	for _, a := range agents {
		if a.ID == ref {
			return a, nil
		}
	}
	var matches []models.Agent
	for _, a := range agents {
		if strings.EqualFold(a.Name, ref) || strings.EqualFold(a.FQDN, ref) {
			matches = append(matches, a)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return models.Agent{}, fmt.Errorf("no agent with id, name or FQDN %q", ref)
	}
	return models.Agent{}, fmt.Errorf("%d agents are called %q; use the agent id", len(matches), ref)
}

// formatAgentStatus renders the fields an operator checks first.
func formatAgentStatus(a models.Agent) string {
	lastSeen := "-"
	if a.LastSeen != nil && !a.LastSeen.IsZero() {
		lastSeen = a.LastSeen.Local().Format(time.RFC3339)
	}
	rows := [][2]string{
		{"ID", a.ID},
		{"Name", dash(a.Name)},
		{"FQDN", dash(a.FQDN)},
		{"Status", string(a.Status)},
		{"Last seen", lastSeen},
		{"Public IP", dash(a.PublicIP)},
		{"Version", dash(a.Version)},
		{"Proxy mode", dash(string(a.ProxyMode))},
		{"Proxy", agentProxyState(a)},
		{"Last error", dash(a.LastError)},
	}
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-14s %s\n", r[0]+":", r[1])
	}
	return strings.TrimRight(b.String(), "\n")
}

// agentListRow is one row of `agent list`, matching its column headers.
func agentListRow(a models.Agent) []string {
	return []string{a.ID, a.Name, a.FQDN, string(a.Status), dash(a.Version), agentProxyState(a)}
}

// agentProxyState says what the agent's proxy is doing, the way the dashboard
// reads it (web/src/lib/status.ts): CaddyRunning describes only the built-in
// Caddy, so an existing-mode agent is judged by the detected host proxy and
// its permission self-test instead.
func agentProxyState(a models.Agent) string {
	if a.ProxyMode != "existing" {
		if a.CaddyRunning {
			return "built-in (running)"
		}
		return "built-in (stopped)"
	}
	kind := "existing"
	if a.ProxyDetection != nil && a.ProxyDetection.Kind != "" {
		kind = a.ProxyDetection.Kind
	}
	p := a.ProxyPermissions
	switch {
	case p == nil || !p.Checked:
		return kind + " (not checked)"
	case !p.CanReload:
		return kind + " (cannot reload)"
	case !p.CanWrite:
		return kind + " (cannot write config)"
	default:
		return kind + " (ok)"
	}
}

// --- zone ----------------------------------------------------------------

func cmdZone(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("zone list", rest, "", nil)
		var zones []models.Zone
		if err := c.getInto("/api/v1/zones", &zones); err != nil {
			fatalf("%v", err)
		}
		printZones(c, zones)

	case "add":
		var provider, name, externalID string
		c, _, _ := parseClient("zone add", rest, "", func(fs *flag.FlagSet) {
			fs.StringVar(&provider, "provider", "", "Provider ID")
			fs.StringVar(&name, "name", "", "Zone name (e.g. example.com)")
			fs.StringVar(&externalID, "external-id", "", "Provider-side zone ID (default: looked up by name)")
		})
		if provider == "" || name == "" {
			fatalf("--provider and --name are required")
		}
		raw, err := c.do(http.MethodPost, "/api/v1/zones", map[string]string{
			"provider_id": provider, "name": name, "external_id": externalID,
		})
		if err != nil {
			fatalf("%v", err)
		}
		msg, elsewhere := zoneAddMessage(raw)
		c.emit(raw, msg)
		if elsewhere && c.asJSON {
			// The JSON answer looks like success to a script that reads the id.
			fmt.Fprintln(os.Stderr, msg)
		}

	case "delete":
		var cascade *bool
		c, _, id := parseClient("zone delete", rest, "zone id", func(fs *flag.FlagSet) {
			cascade = fs.Bool("cascade", false, "also delete dependent domains (torn down through the reconciler; the zone is removed once their teardown finishes)")
		})
		url := "/api/v1/zones/" + id
		if *cascade {
			url += "?cascade=true"
		}
		raw, err := c.del(url)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "zone deleted: "+id)

	default:
		usage("zone", "list", "add", "delete <id> [--cascade]")
	}
}

// zoneAddMessage says what a zone create did. elsewhere is true when the zone
// was not added because another provider has it.
func zoneAddMessage(raw []byte) (msg string, elsewhere bool) {
	var z struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Existing     bool   `json:"existing"`
		ProviderID   string `json:"provider_id"`
		ProviderName string `json:"provider_name"`
	}
	_ = json.Unmarshal(raw, &z)
	switch {
	case z.ProviderID != "":
		return fmt.Sprintf("zone not added: %s is already connected through provider %q (%s) and stays there: %s", z.Name, z.ProviderName, z.ProviderID, z.ID), true
	case z.Existing:
		return "zone already exists: " + z.ID, false
	}
	return "zone created: " + z.ID, false
}

// availableZone is a zone the provider's credentials reach.
type availableZone struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Added bool   `json:"added"`
}

// availableZones asks the provider for the zones its stored credentials reach.
func availableZones(c *client, providerID string) (json.RawMessage, []availableZone, error) {
	raw, err := c.do(http.MethodPost, "/api/v1/providers/"+providerID+"/test", nil)
	if err != nil {
		return nil, nil, err
	}
	var res struct {
		Valid      bool             `json:"valid"`
		Message    string           `json:"message"`
		ListsZones *bool            `json:"lists_zones"`
		Zones      *json.RawMessage `json:"zones"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, nil, fmt.Errorf("unexpected answer: %w", err)
	}
	if res.ListsZones != nil && !*res.ListsZones {
		return nil, nil, fmt.Errorf("this provider cannot list its zones; add one by name with: nurproxy zone add --provider %s --name <zone>", providerID)
	}
	if !res.Valid || res.Zones == nil {
		return nil, nil, fmt.Errorf("the provider's zones could not be listed: %s", res.Message)
	}
	var zones []availableZone
	if err := json.Unmarshal(*res.Zones, &zones); err != nil {
		return nil, nil, fmt.Errorf("unexpected answer: %w", err)
	}
	return *res.Zones, zones, nil
}

// --- agent ---------------------------------------------------------------

func cmdAgent(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("agent list", rest, "", nil)
		var agents []models.Agent
		if err := c.getInto("/api/v1/agents", &agents); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(agents), "")
			return
		}
		rows := make([][]string, len(agents))
		for i, a := range agents {
			rows[i] = agentListRow(a)
		}
		printTable([]string{"ID", "NAME", "FQDN", "STATUS", "VERSION", "PROXY"}, rows)

	case "status":
		// GET /agents/{id}/status is the agent's own endpoint (agent token
		// only), so the admin CLI reads the agent list and picks one out. That
		// also lets the operator name the agent instead of pasting its UUID.
		c, _, ref := parseClient("agent status", rest, "agent id, name or FQDN", nil)
		var agents []models.Agent
		if err := c.getInto("/api/v1/agents", &agents); err != nil {
			fatalf("%v", err)
		}
		a, err := findAgent(agents, ref)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(mustJSON(a), formatAgentStatus(a))

	case "adopt":
		var name, fqdn, zones, dnsMode, families string
		var ddns int
		c, _, id := parseClient("agent adopt", rest, "agent id", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "Friendly name")
			fs.StringVar(&fqdn, "fqdn", "", "Anchor FQDN override")
			fs.StringVar(&zones, "zones", "", "Comma-separated zone IDs")
			fs.StringVar(&dnsMode, "dns-mode", "", "DNS mode")
			fs.IntVar(&ddns, "ddns-interval", 0, "DDNS interval (seconds)")
			fs.StringVar(&families, "anchor-families", "", "Anchor records: both, v4 (A only) or v6 (AAAA only; visitors without IPv6 cannot reach the domains)")
		})
		body := map[string]interface{}{}
		putStr(body, "name", name)
		putStr(body, "fqdn", fqdn)
		putStr(body, "dns_mode", dnsMode)
		putStr(body, "anchor_families", families)
		if ddns > 0 {
			body["ddns_interval"] = ddns
		}
		if zones != "" {
			body["zone_ids"] = splitCSV(zones)
		}
		raw, err := c.do(http.MethodPut, "/api/v1/agents/"+id+"/adopt", body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "agent adopted: "+id)

	case "update":
		var name, fqdn, zones, dnsMode, families string
		var ddns int
		c, _, id := parseClient("agent update", rest, "agent id", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "Friendly name")
			fs.StringVar(&fqdn, "fqdn", "", "Anchor FQDN")
			fs.StringVar(&zones, "zones", "", "Comma-separated zone IDs")
			fs.StringVar(&dnsMode, "dns-mode", "", "DNS mode")
			fs.IntVar(&ddns, "ddns-interval", 0, "DDNS interval (seconds)")
			fs.StringVar(&families, "anchor-families", "", "Anchor records: both, v4 (A only) or v6 (AAAA only; visitors without IPv6 cannot reach the domains)")
		})
		body := map[string]interface{}{}
		putStr(body, "name", name)
		putStr(body, "fqdn", fqdn)
		putStr(body, "dns_mode", dnsMode)
		putStr(body, "anchor_families", families)
		if ddns > 0 {
			body["ddns_interval"] = ddns
		}
		if zones != "" {
			body["zone_ids"] = splitCSV(zones)
		}
		raw, err := c.do(http.MethodPut, "/api/v1/agents/"+id, body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "agent updated: "+id)

	case "reject":
		c, _, id := parseClient("agent reject", rest, "agent id", nil)
		raw, err := c.do(http.MethodPut, "/api/v1/agents/"+id+"/reject", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "agent rejected: "+id)

	case "delete":
		var cascade *bool
		c, _, id := parseClient("agent delete", rest, "agent id", func(fs *flag.FlagSet) {
			cascade = fs.Bool("cascade", false, "also delete dependent domains (torn down through the reconciler; the agent is removed once their teardown finishes)")
		})
		url := "/api/v1/agents/" + id
		if *cascade {
			url += "?cascade=true"
		}
		raw, err := c.del(url)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "agent deleted: "+id)

	case "upgrade":
		cmdAgentUpgrade(rest)

	case "upgrades":
		c, _, id := parseClient("agent upgrades", rest, "agent id", nil)
		var ups []models.AgentUpgrade
		if err := c.getInto("/api/v1/agents/"+id+"/upgrades", &ups); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(ups), "")
			return
		}
		rows := make([][]string, len(ups))
		for i, u := range ups {
			rows[i] = []string{u.ID, u.CreatedAt.Local().Format("2006-01-02 15:04"), dash(u.FromVersion), u.TargetVersion, string(u.State), u.Trigger, dash(u.Error)}
		}
		printTable([]string{"ID", "STARTED", "FROM", "TO", "STATE", "TRIGGER", "ERROR"}, rows)

	case "auto-upgrade":
		var enabled *bool
		c, _, id := parseClient("agent auto-upgrade", rest, "agent id", func(fs *flag.FlagSet) {
			enabled = fs.Bool("enabled", false, "upgrade this agent to the orchestrator's version automatically (off by default)")
		})
		raw, err := c.do(http.MethodPut, "/api/v1/agents/"+id+"/auto-upgrade", map[string]bool{"enabled": *enabled})
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, fmt.Sprintf("agent %s auto-upgrade: %t", id, *enabled))

	default:
		usage("agent", "list", "status <id>", "adopt <id>", "update <id>", "reject <id>", "delete <id> [--cascade]",
			"upgrade <id> [--version X] [--allow-prerelease] [--wait]", "upgrade --all-outdated [--version X] [--allow-prerelease] [--wait]", "upgrades <id>", "auto-upgrade <id> --enabled=true|false")
	}
}

// cmdAgentUpgrade handles `agent upgrade <id>` and `agent upgrade
// --all-outdated`. The target defaults to the orchestrator's own version.
func cmdAgentUpgrade(args []string) {
	all := false
	for _, a := range args {
		if a == "--all-outdated" || a == "-all-outdated" || a == "--all-outdated=true" {
			all = true
		}
	}
	var version string
	var wait, allowPrerelease *bool
	setup := func(fs *flag.FlagSet) {
		fs.StringVar(&version, "version", "", "target release (default: the orchestrator's version)")
		wait = fs.Bool("wait", false, "wait until the upgrade (or rollout) finishes")
		allowPrerelease = fs.Bool("allow-prerelease", false, "allow a pre-release target (-rc, -beta); refused otherwise")
		fs.Bool("all-outdated", false, "upgrade every outdated agent, one at a time, stopping at the first failure")
	}
	body := map[string]any{}
	if all {
		c, _, _ := parseClient("agent upgrade", args, "", setup)
		if version != "" {
			body["version"] = version
		}
		if *allowPrerelease {
			body["allow_prerelease"] = true
		}
		raw, err := c.do(http.MethodPost, "/api/v1/agents/upgrade-outdated", body)
		if err != nil {
			fatalf("%v", err)
		}
		if !*wait {
			c.emit(raw, fmt.Sprintf("rollout %s to %s started", gjson(raw, "id"), gjson(raw, "target_version")))
			return
		}
		for {
			time.Sleep(3 * time.Second)
			var resp struct {
				Rollout *struct {
					State  string `json:"state"`
					Error  string `json:"error"`
					Agents []struct {
						Name  string `json:"name"`
						State string `json:"state"`
						Error string `json:"error"`
					} `json:"agents"`
				} `json:"rollout"`
			}
			if err := c.getInto("/api/v1/agents/upgrade-rollout", &resp); err != nil {
				fatalf("%v", err)
			}
			if resp.Rollout == nil || resp.Rollout.State == "running" {
				continue
			}
			for _, a := range resp.Rollout.Agents {
				fmt.Printf("%-30s %-10s %s\n", a.Name, a.State, a.Error)
			}
			if resp.Rollout.State != "done" {
				fatalf("rollout %s: %s", resp.Rollout.State, resp.Rollout.Error)
			}
			fmt.Println("rollout done")
			return
		}
	}
	c, _, id := parseClient("agent upgrade", args, "agent id", setup)
	if version != "" {
		body["version"] = version
	}
	if *allowPrerelease {
		body["allow_prerelease"] = true
	}
	raw, err := c.do(http.MethodPost, "/api/v1/agents/"+id+"/upgrade", body)
	if err != nil {
		fatalf("%v", err)
	}
	if !*wait {
		c.emit(raw, fmt.Sprintf("upgrade %s of agent %s to %s requested", gjson(raw, "id"), id, gjson(raw, "target_version")))
		return
	}
	upgradeID := gjson(raw, "id")
	last := ""
	for {
		var ups []models.AgentUpgrade
		if err := c.getInto("/api/v1/agents/"+id+"/upgrades", &ups); err != nil {
			fatalf("%v", err)
		}
		for _, u := range ups {
			if u.ID != upgradeID {
				continue
			}
			if string(u.State) != last {
				last = string(u.State)
				fmt.Println(last)
			}
			if u.State.Terminal() {
				if u.State != models.UpgradeDone {
					fatalf("upgrade %s: %s", u.State, u.Error)
				}
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
}

// --- server --------------------------------------------------------------

func cmdServer(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, agentID := parseClient("server list", rest, "agent id", nil)
		var servers []models.Server
		if err := c.getInto("/api/v1/agents/"+agentID+"/servers", &servers); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(servers), "")
			return
		}
		rows := make([][]string, len(servers))
		for i, s := range servers {
			rows[i] = []string{s.ID, s.Name, s.Address, dash(s.Notes)}
		}
		printTable([]string{"ID", "NAME", "ADDRESS", "NOTES"}, rows)

	case "add":
		var name, address, notes string
		c, _, agentID := parseClient("server add", rest, "agent id", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "Server name")
			fs.StringVar(&address, "address", "", "Backend IP address or hostname as the agent reaches it, without a port (the port is set per domain)")
			fs.StringVar(&notes, "notes", "", "Notes (optional)")
		})
		if name == "" || address == "" {
			fatalf("--name and --address are required")
		}
		raw, err := c.do(http.MethodPost, "/api/v1/agents/"+agentID+"/servers", map[string]string{
			"name": name, "address": address, "notes": notes,
		})
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "server created: "+gjson(raw, "id"))

	case "update":
		var name, address, notes string
		c, _, id := parseClient("server update", rest, "server id", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", "", "Server name")
			fs.StringVar(&address, "address", "", "Backend address")
			fs.StringVar(&notes, "notes", "", "Notes")
		})
		body := map[string]interface{}{}
		putStr(body, "name", name)
		putStr(body, "address", address)
		putStr(body, "notes", notes)
		raw, err := c.do(http.MethodPut, "/api/v1/servers/"+id, body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "server updated: "+id)

	case "delete":
		var cascade *bool
		c, _, id := parseClient("server delete", rest, "server id", func(fs *flag.FlagSet) {
			cascade = fs.Bool("cascade", false, "also delete dependent domains (torn down through the reconciler; the server is removed once their teardown finishes)")
		})
		url := "/api/v1/servers/" + id
		if *cascade {
			url += "?cascade=true"
		}
		raw, err := c.del(url)
		var conflict *apiStatusError
		if errors.As(err, &conflict) && conflict.Status == http.StatusConflict {
			if c.asJSON {
				fmt.Println(strings.TrimSpace(string(conflict.Body)))
				os.Exit(1)
			}
			fatalf("%s", serverDeleteConflict(conflict.Body, id))
		}
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "server deleted: "+id)

	default:
		usage("server", "list <agent-id>", "add <agent-id>", "update <id>", "delete <id> [--cascade]")
	}
}

// --- domain --------------------------------------------------------------

// addLoggingFlags registers the per-domain logging flags shared by
// `domain add` and `domain update`. The orchestrator validates the values.
func addLoggingFlags(fs *flag.FlagSet, accessLog, errorLogLevel *string) {
	fs.StringVar(accessLog, "access-log", "", `Access log for this domain: "off" or "default" (host-wide log)`)
	fs.StringVar(errorLogLevel, "error-log-level", "", `Minimum error log level for this domain (info, notice, warn, error, crit, alert, emerg) or "default"`)
}

// tlsWildcardFlagHelp documents --tls-wildcard on `domain add` / `domain update`.
const tlsWildcardFlagHelp = "Serve this domain from its zone's shared *.<zone> certificate (central TLS, single label below the zone only). " +
	"The same private key is then installed on every agent serving a wildcard domain of the zone"

func cmdDomain(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		var agentID, serverID, status string
		c, _, _ := parseClient("domain list", rest, "", func(fs *flag.FlagSet) {
			fs.StringVar(&agentID, "agent", "", "Filter by agent ID")
			fs.StringVar(&serverID, "server", "", "Filter by server ID")
			fs.StringVar(&status, "status", "", "Filter by status")
		})
		q := url.Values{}
		putQuery(q, "agent_id", agentID)
		putQuery(q, "server_id", serverID)
		putQuery(q, "status", status)
		path := "/api/v1/domains"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		var domains []models.Domain
		if err := c.getInto(path, &domains); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(domains), "")
			return
		}
		servers, zones := serverNames(c), zoneNames(c)
		rows := make([][]string, len(domains))
		for i, d := range domains {
			name := d.Subdomain
			if z, ok := zones[d.ZoneID]; ok {
				name = d.FQDN(z)
			}
			server := d.ServerID
			if n, ok := servers[d.ServerID]; ok {
				server = n
			}
			rows[i] = []string{
				strconv.FormatInt(d.ID, 10), name, server,
				strconv.Itoa(d.Port), proxiedCell(d.Proxied), dnsCell(d), string(d.Status), dash(d.ErrorMsg),
			}
		}
		printTable([]string{"ID", "DOMAIN", "SERVER", "PORT", "PROXIED", "DNS", "STATUS", "REASON"}, rows)

	case "get":
		c, _, id := parseClient("domain get", rest, "domain id", nil)
		var d models.Domain
		if err := c.getInto("/api/v1/domains/"+id, &d); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(d), "")
			return
		}
		printTable([]string{"FIELD", "VALUE"}, [][]string{
			{"id", strconv.FormatInt(d.ID, 10)},
			{"subdomain", d.Subdomain},
			{"zone", d.ZoneID},
			{"server", d.ServerID},
			{"port", strconv.Itoa(d.Port)},
			{"cert_only", strconv.FormatBool(d.CertOnly)},
			{"proxied", proxiedCell(d.Proxied)},
			{"dns", dnsCell(d)},
			{"dns_record_id", dnsRecordIDCell(d)},
			{"status", string(d.Status)},
			{"reason", dash(d.ErrorMsg)},
			{"dns_error", dash(d.DNSError)},
		})

	case "add":
		var subdomain, zone, server, sslMode, proxyFile, proxied, accessLog, errorLogLevel string
		var port int
		var ws, forceHTTPS, tlsWildcard bool
		c, fs, _ := parseClient("domain add", rest, "", func(fs *flag.FlagSet) {
			addLoggingFlags(fs, &accessLog, &errorLogLevel)
			fs.BoolVar(&tlsWildcard, "tls-wildcard", false, tlsWildcardFlagHelp)
			fs.StringVar(&subdomain, "subdomain", "", "Subdomain label")
			fs.StringVar(&zone, "zone", "", "Zone ID")
			fs.StringVar(&server, "server", "", "Server ID")
			fs.IntVar(&port, "port", 0, "Upstream port")
			fs.BoolVar(&ws, "websocket", false, "Enable WebSocket support")
			fs.BoolVar(&forceHTTPS, "force-https", false, "Force HTTPS redirect")
			fs.StringVar(&sslMode, "ssl-mode", "", "SSL mode (auto, ...)")
			fs.StringVar(&proxyFile, "proxy-config-file", "", "Path to a ProxyConfig JSON file (advanced)")
			fs.StringVar(&proxied, "proxied", "", proxiedFlagHelp)
		})
		if subdomain == "" || zone == "" || server == "" || port == 0 {
			fatalf("--subdomain, --zone, --server and --port are required")
		}
		body := map[string]interface{}{
			"subdomain": subdomain, "zone_id": zone, "server_id": server, "port": port,
			"websocket": ws, "force_https": forceHTTPS,
		}
		putStr(body, "ssl_mode", sslMode)
		if proxied != "" {
			body["proxied"] = parseProxiedFlag(proxied)
		}
		putStr(body, "access_log", accessLog)
		putStr(body, "error_log_level", errorLogLevel)
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "tls-wildcard" {
				body["tls_wildcard"] = tlsWildcard
			}
		})
		if proxyFile != "" {
			body["proxy_config"] = json.RawMessage(readFileArg(proxyFile))
		}
		raw, err := c.do(http.MethodPost, "/api/v1/domains", body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "domain created: "+gjson(raw, "id"))

	case "update":
		var subdomain, zone, server, sslMode, proxied, accessLog, errorLogLevel string
		var port int
		var ws, forceHTTPS, tlsWildcard bool
		c, fs, id := parseClient("domain update", rest, "domain id", func(fs *flag.FlagSet) {
			addLoggingFlags(fs, &accessLog, &errorLogLevel)
			fs.BoolVar(&tlsWildcard, "tls-wildcard", false, tlsWildcardFlagHelp)
			fs.StringVar(&subdomain, "subdomain", "", "Subdomain label")
			fs.StringVar(&zone, "zone", "", "Zone ID")
			fs.StringVar(&server, "server", "", "Server ID")
			fs.IntVar(&port, "port", 0, "Upstream port")
			fs.BoolVar(&ws, "websocket", false, "Enable WebSocket support")
			fs.BoolVar(&forceHTTPS, "force-https", false, "Force HTTPS redirect")
			fs.StringVar(&sslMode, "ssl-mode", "", "SSL mode")
			fs.StringVar(&proxied, "proxied", "", proxiedFlagHelp)
		})
		body := map[string]interface{}{}
		putStr(body, "subdomain", subdomain)
		putStr(body, "zone_id", zone)
		putStr(body, "server_id", server)
		putStr(body, "ssl_mode", sslMode)
		if port > 0 {
			body["port"] = port
		}
		// Bools only sent when the corresponding flag was explicitly set, so we
		// don't silently flip them off on every update.
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "websocket":
				body["websocket"] = ws
			case "force-https":
				body["force_https"] = forceHTTPS
			case "proxied":
				body["proxied"] = parseProxiedFlag(proxied)
			case "access-log":
				body["access_log"] = accessLog
			case "error-log-level":
				body["error_log_level"] = errorLogLevel
			case "tls-wildcard":
				body["tls_wildcard"] = tlsWildcard
			}
		})
		raw, err := c.do(http.MethodPut, "/api/v1/domains/"+id, body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "domain updated: "+id)

	case "delete":
		c, _, id := parseClient("domain delete", rest, "domain id", nil)
		raw, err := c.del("/api/v1/domains/" + id)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "domain marked for deletion: "+id)

	case "dns-takeover":
		var dryRun bool
		var expect string
		c, fs, id := parseClient("domain dns-takeover", rest, "domain id", func(fs *flag.FlagSet) {
			fs.BoolVar(&dryRun, "dry-run", false, "Only list the records the takeover would delete; change nothing")
			fs.StringVar(&expect, "expect-delete", "", "Comma-separated record ids from --dry-run; refuse if the records at the name changed (\"none\" when it listed none)")
		})
		path := "/api/v1/domains/" + id + "/dns/takeover"
		var body any
		if dryRun {
			path += "?dry_run=true"
		} else if ids, set := expectDeleteIDs(fs, expect); set {
			body = map[string]any{"expect_delete": ids}
		}
		raw, err := c.do(http.MethodPost, path, body)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, takeoverText(raw, dryRun, id))

	case "set-cert":
		var certFile, keyFile string
		var keep bool
		c, fs, id := parseClient("domain set-cert", rest, "domain id", func(fs *flag.FlagSet) {
			fs.StringVar(&certFile, "cert", "", "PEM file with the certificate, leaf first, chain optional (e.g. fullchain.pem)")
			// --key is the API key (shared client flag), so the key file has its own name.
			fs.StringVar(&keyFile, "key-file", "", "PEM file with the unencrypted private key (e.g. privkey.pem)")
			fs.StringVar(&keyFile, "privkey", "", "Alias for --key-file")
			fs.BoolVar(&keep, "keep", false, "Keep this certificate: automatic renewal does not replace it with a Let's Encrypt one (--keep=false hands it back)")
		})
		if certFile == "" || keyFile == "" {
			fatalf("domain set-cert: --cert and --key-file are required")
		}
		body := map[string]any{
			"cert_pem": string(readFileArg(certFile)),
			"key_pem":  string(readFileArg(keyFile)),
		}
		if flagSet(fs, "keep") {
			body["keep"] = keep
		}
		raw, err := c.do(http.MethodPut, "/api/v1/domains/"+id+"/certificate", body)
		if err != nil {
			fatalf("%v", err)
		}
		msg := "certificate imported for domain " + id + ", expires " + day(gjson(raw, "expires_at"))
		if gjson(raw, "keep") == "true" {
			msg += "; kept, automatic renewal will not replace it"
		} else if after := gjson(raw, "renewal_after"); after != "" {
			msg += "; Let's Encrypt replaces it from " + day(after) + "\nto keep it instead: nurproxy cert keep " + gjson(raw, "host")
		}
		if warning := gjson(raw, "warning"); warning != "" {
			msg += "\nwarning: " + warning
		}
		c.emit(raw, msg)

	case "cert-candidates":
		c, _, id := parseClient("domain cert-candidates", rest, "domain id", nil)
		cands := fetchCertCandidates(c, id)
		if c.asJSON {
			c.emit(mustJSON(cands), "")
			return
		}
		rows := make([][]string, 0, len(cands.Candidates))
		for _, cand := range cands.Candidates {
			state := "yes"
			if !cand.Adoptable {
				state = "no: " + cand.Reason
			}
			rows = append(rows, []string{cand.AgentName, cand.Fingerprint, strings.Join(cand.Names, ","),
				cand.NotAfter.Format("2006-01-02"), cand.Source, cand.CertPath, state})
		}
		printTable([]string{"AGENT", "FINGERPRINT", "NAMES", "EXPIRES", "SOURCE", "PATH", "ADOPTABLE"}, rows)
		for _, h := range cands.Hints {
			fmt.Fprintf(os.Stderr, "note: agent %s cannot scan %s: %s\n", h.AgentName, h.Path, h.Error)
		}

	case "adopt-cert":
		var fingerprint, fromAgent string
		c, _, id := parseClient("domain adopt-cert", rest, "domain id", func(fs *flag.FlagSet) {
			fs.StringVar(&fingerprint, "fingerprint", "", "SHA-256 fingerprint from 'domain cert-candidates' (optional when the serving agent has exactly one adoptable certificate)")
			fs.StringVar(&fromAgent, "from-agent", "", "Agent ID to take the certificate from when it is not the serving agent (requires --fingerprint)")
		})
		if fromAgent != "" && fingerprint == "" {
			fatalf("domain adopt-cert: --from-agent requires --fingerprint")
		}
		if fingerprint == "" {
			fp, err := pickServingCandidate(fetchCertCandidates(c, id).Candidates, id)
			if err != nil {
				fatalf("domain adopt-cert: %v", err)
			}
			fingerprint = fp
		}
		raw, err := c.do(http.MethodPost, "/api/v1/domains/"+id+"/certificate/adopt", map[string]string{
			"fingerprint": fingerprint, "agent_id": fromAgent,
		})
		if err != nil {
			fatalf("%v", err)
		}
		msg := "certificate adopted for domain " + id + " from " + gjson(raw, "source_path") + ", expires " + gjson(raw, "expires_at")
		if warning := gjson(raw, "warning"); warning != "" {
			msg += "\nwarning: " + warning
		}
		c.emit(raw, msg)

	case "issue-cert":
		c, _, id := parseClient("domain issue-cert", rest, "domain id", nil)
		raw, err := c.do(http.MethodPost, "/api/v1/domains/"+id+"/certificate/issue-now", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, gjson(raw, "message"))

	case "backups":
		var set string
		var clear bool
		c, fs, id := parseClient("domain backups", rest, "domain id", func(fs *flag.FlagSet) {
			fs.StringVar(&set, "set", "", "Comma-separated backup server IDs, most preferred first (each on its own agent that serves the zone)")
			fs.BoolVar(&clear, "clear", false, "Remove all backup servers (no failover)")
		})
		setGiven := false
		fs.Visit(func(f *flag.Flag) { setGiven = setGiven || f.Name == "set" })
		if setGiven && clear {
			fatalf("domain backups: use either --set or --clear")
		}
		if !setGiven && !clear {
			printFailover(c, id)
			return
		}
		ids := splitCSV(set)
		raw, err := c.do(http.MethodPut, "/api/v1/domains/"+id+"/backups", map[string]any{"server_ids": ids})
		if err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(raw, "")
			return
		}
		if len(ids) == 0 {
			fmt.Println("backup servers removed for domain " + id)
		} else {
			fmt.Println("backup servers set for domain " + id + ": " + strings.Join(ids, ", "))
		}
		printFailoverStatus(raw)

	case "failover":
		c, _, id := parseClient("domain failover", rest, "domain id", nil)
		printFailover(c, id)

	case "maintenance":
		var mf maintenanceFlags
		c, fs, id := parseClient("domain maintenance", rest, "domain id", mf.register)
		body, err := mf.body(fs, time.Now())
		if err != nil {
			fatalf("domain maintenance: %v", err)
		}
		path := "/api/v1/domains/" + id + "/maintenance"
		var raw []byte
		if len(body) == 0 {
			raw, err = c.get(path)
		} else {
			raw, err = c.do(http.MethodPut, path, body)
		}
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, maintenanceText(raw))

	case "route":
		cmdDomainRoute(rest)

	default:
		usage("domain", "list", "get <id>", "add", "update <id>", "delete <id>", "dns-takeover [--dry-run] <id>", "set-cert <id> --cert FILE --key-file FILE [--keep]",
			"route list <id>", "route add <id> --path P --server S --port N [--match prefix|exact]", "route remove <id> --path P [--match prefix|exact]",
			"backups <id> [--set srv-a,srv-b | --clear]", "failover <id>",
			"maintenance <id> [--on | --off] [--until TIME | --for DURATION | --no-end] [--allow IP,CIDR | --allow none] [--page-file FILE | --standard-page]",
			"cert-candidates <id>", "adopt-cert <id> [--fingerprint FP [--from-agent ID]]", "issue-cert <id>")
	}
}

// maintenanceFlags are the flags of `domain maintenance`.
type maintenanceFlags struct {
	on, off, noEnd, standardPage bool
	until, allow, pageFile       string
	forDur                       time.Duration
}

func (m *maintenanceFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&m.on, "on", false, "Switch maintenance on: 503 with the maintenance page for everyone not allowed")
	fs.BoolVar(&m.off, "off", false, "Switch maintenance off")
	fs.StringVar(&m.until, "until", "", "End time, RFC 3339 (e.g. 2026-12-24T18:00:00Z); maintenance switches off then and Retry-After names it")
	fs.DurationVar(&m.forDur, "for", 0, "End time as a duration from now (e.g. 2h)")
	fs.BoolVar(&m.noEnd, "no-end", false, "Remove the end time")
	fs.StringVar(&m.allow, "allow", "", "Comma-separated IPs or CIDR ranges that still reach the backend (replaces the list; \"none\" empties it)")
	fs.StringVar(&m.pageFile, "page-file", "", "HTML file with the domain's own maintenance page")
	fs.BoolVar(&m.standardPage, "standard-page", false, "Remove the own page; the domain shows the standard maintenance page")
}

// body is the PUT body for the flags given; empty when only the state is
// asked for.
func (m *maintenanceFlags) body(fs *flag.FlagSet, now time.Time) (map[string]any, error) {
	given := func(name string) bool { return flagSet(fs, name) }
	exclusive := func(names ...string) error {
		var set []string
		for _, n := range names {
			if given(n) {
				set = append(set, "--"+n)
			}
		}
		if len(set) > 1 {
			return fmt.Errorf("use only one of %s", strings.Join(set, ", "))
		}
		return nil
	}
	for _, group := range [][]string{{"on", "off"}, {"until", "for", "no-end"}, {"page-file", "standard-page"}} {
		if err := exclusive(group...); err != nil {
			return nil, err
		}
	}
	body := map[string]any{}
	if given("on") {
		body["enabled"] = m.on
	}
	if given("off") {
		body["enabled"] = !m.off
	}
	switch {
	case given("until"):
		body["until"] = m.until
	case given("for"):
		if m.forDur <= 0 {
			return nil, fmt.Errorf("--for must be a positive duration like 2h")
		}
		body["until"] = now.Add(m.forDur).UTC().Truncate(time.Second).Format(time.RFC3339)
	case given("no-end") && m.noEnd:
		body["until"] = nil
	}
	if given("allow") {
		allow := splitCSV(m.allow)
		if len(allow) == 1 && strings.EqualFold(allow[0], "none") {
			allow = []string{}
		}
		if allow == nil {
			allow = []string{}
		}
		body["allow"] = allow
	}
	switch {
	case given("page-file"):
		body["html"] = string(readFileArg(m.pageFile))
	case given("standard-page") && m.standardPage:
		body["html"] = nil
	}
	return body, nil
}

// maintenanceText is the human summary of a GET/PUT .../maintenance answer.
func maintenanceText(raw []byte) string {
	var v struct {
		Enabled           bool               `json:"enabled"`
		Active            bool               `json:"active"`
		Until             *time.Time         `json:"until"`
		Allow             []string           `json:"allow"`
		Page              struct{ Set bool } `json:"page"`
		UnsupportedAgents []string           `json:"unsupported_agents"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return prettyJSON(raw)
	}
	state := "off"
	switch {
	case v.Active:
		state = "on"
	case v.Enabled:
		state = "on, end time reached (switching off)"
	}
	lines := []string{"maintenance: " + state}
	if v.Until != nil {
		lines = append(lines, "until:       "+v.Until.Local().Format("2006-01-02 15:04:05 MST"))
	}
	allow := "none"
	if len(v.Allow) > 0 {
		allow = strings.Join(v.Allow, ", ")
	}
	lines = append(lines, "allowed:     "+allow)
	page := "standard"
	if v.Page.Set {
		page = "own"
	}
	lines = append(lines, "page:        "+page)
	if len(v.UnsupportedAgents) > 0 {
		lines = append(lines, "warning: these agents cannot serve maintenance and keep proxying the domain: "+strings.Join(v.UnsupportedAgents, ", "))
	}
	return strings.Join(lines, "\n")
}

// certCandidateRow mirrors one entry of GET /api/v1/domains/{id}/certificate/candidates.
type certCandidateRow struct {
	models.DiscoveredCert
	AgentID   string `json:"agent_id"`
	AgentName string `json:"agent_name"`
	Serving   bool   `json:"serving"`
	Adoptable bool   `json:"adoptable"`
	Reason    string `json:"reason"`
}

// pickServingCandidate returns the fingerprint of the one adoptable
// certificate on the domain's serving agent. Certificates on other agents are
// never picked implicitly: taking a key from another host needs --fingerprint
// and --from-agent.
func pickServingCandidate(cands []certCandidateRow, domainID string) (string, error) {
	var picked []certCandidateRow
	for _, cand := range cands {
		if cand.Adoptable && cand.Serving {
			picked = append(picked, cand)
		}
	}
	if len(picked) != 1 {
		return "", fmt.Errorf("the serving agent has %d adoptable certificates; pick one with --fingerprint (see 'domain cert-candidates %s')", len(picked), domainID)
	}
	return picked[0].Fingerprint, nil
}

type certCandidates struct {
	Host       string             `json:"host"`
	Candidates []certCandidateRow `json:"candidates"`
	Hints      []struct {
		AgentName string `json:"agent_name"`
		Path      string `json:"path"`
		Error     string `json:"error"`
	} `json:"hints"`
}

func fetchCertCandidates(c *client, domainID string) certCandidates {
	var out certCandidates
	if err := c.getInto("/api/v1/domains/"+domainID+"/certificate/candidates", &out); err != nil {
		fatalf("%v", err)
	}
	return out
}

// printFailover shows which servers may serve a domain and where its DNS
// record points (#74).
func printFailover(c *client, id string) {
	raw, err := c.get("/api/v1/domains/" + id + "/failover")
	if err != nil {
		fatalf("%v", err)
	}
	if c.asJSON {
		c.emit(raw, "")
		return
	}
	printFailoverStatus(raw)
}

func printFailoverStatus(raw []byte) {
	var st models.DomainFailoverStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		fatalf("decoding failover status: %v", err)
	}
	rows := make([][]string, len(st.Candidates))
	for i, cand := range st.Candidates {
		role := "backup " + strconv.Itoa(cand.Priority)
		if cand.Primary {
			role = "primary"
		}
		active, health := "", "up"
		if cand.Active {
			active = "*"
		}
		if !cand.Healthy {
			health = "down"
			if cand.Reason != "" {
				health += " (" + cand.Reason + ")"
			}
		}
		rows[i] = []string{active, role, cand.ServerID, cand.AgentName, cand.AgentFQDN, health}
	}
	printTable([]string{"ACTIVE", "ROLE", "SERVER", "AGENT", "AGENT FQDN", "HEALTH"}, rows)
	if len(st.Candidates) < 2 {
		fmt.Println("no backup servers: the DNS record always points at the primary agent")
	}
	if st.AllDown {
		fmt.Println("every agent is down; the record stays on the active one")
	}
	if st.PendingServerID != "" && st.PendingSince != nil {
		fmt.Printf("failback to %s pending since %s\n", st.PendingServerID, st.PendingSince.Format(time.RFC3339))
	}
}

// cmdDomainRoute manages a domain's path routes. Each change reads the
// stored list, edits it and writes the whole list back as
// proxy_config.routes; the orchestrator validates the result.
func cmdDomainRoute(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, id := parseClient("domain route list", rest, "domain id", nil)
		dom := getDomainForRoutes(c, id)
		if c.asJSON {
			c.emit(mustJSON(dom.ProxyConfig.Routes), "")
			return
		}
		rows := make([][]string, len(dom.ProxyConfig.Routes))
		for i, p := range dom.ProxyConfig.Routes {
			scheme := p.UpstreamScheme
			if scheme == "" {
				scheme = "http"
			}
			rows[i] = []string{p.Match, p.Path, p.ServerID, strconv.Itoa(p.Port), scheme, boolStr(p.WebSocket), boolStr(p.StripPrefix)}
		}
		printTable([]string{"MATCH", "PATH", "SERVER", "PORT", "SCHEME", "WEBSOCKET", "STRIP"}, rows)

	case "add":
		var route models.PathRoute
		c, _, id := parseClient("domain route add", rest, "domain id", func(fs *flag.FlagSet) {
			fs.StringVar(&route.Match, "match", "prefix", `"prefix" (the path and everything below it) or "exact"`)
			fs.StringVar(&route.Path, "path", "", "Request path, e.g. /api")
			fs.StringVar(&route.ServerID, "server", "", "Server ID (must be on the same agent as the domain's server)")
			fs.IntVar(&route.Port, "port", 0, "Upstream port")
			fs.StringVar(&route.UpstreamScheme, "scheme", "", `Upstream scheme: "http" (default) or "https"`)
			fs.BoolVar(&route.WebSocket, "websocket", false, "Enable WebSocket support on this path")
			fs.BoolVar(&route.StripPrefix, "strip-prefix", false, "Remove the path before forwarding (prefix only)")
		})
		if route.Path == "" || route.ServerID == "" || route.Port == 0 {
			fatalf("domain route add: --path, --server and --port are required")
		}
		dom := getDomainForRoutes(c, id)
		routes, err := addPathRoute(dom.ProxyConfig.Routes, route)
		if err != nil {
			fatalf("domain route add: %v", err)
		}
		raw := putDomainRoutes(c, id, routes)
		c.emit(raw, fmt.Sprintf("path route %s (%s) added to domain %s", route.Path, route.Match, id))

	case "remove":
		var match, path string
		c, _, id := parseClient("domain route remove", rest, "domain id", func(fs *flag.FlagSet) {
			fs.StringVar(&match, "match", "", `Only remove the "prefix" or "exact" route for the path (needed when both exist)`)
			fs.StringVar(&path, "path", "", "Request path of the route to remove")
		})
		if path == "" {
			fatalf("domain route remove: --path is required")
		}
		dom := getDomainForRoutes(c, id)
		routes, err := removePathRoute(dom.ProxyConfig.Routes, match, path)
		if err != nil {
			fatalf("domain route remove: %v", err)
		}
		raw := putDomainRoutes(c, id, routes)
		c.emit(raw, fmt.Sprintf("path route %s removed from domain %s", path, id))

	default:
		usage("domain route", "list <domain id>",
			"add <domain id> --path P --server S --port N [--match prefix|exact] [--scheme https] [--websocket] [--strip-prefix]",
			"remove <domain id> --path P [--match prefix|exact]")
	}
}

func getDomainForRoutes(c *client, id string) models.Domain {
	var dom models.Domain
	if err := c.getInto("/api/v1/domains/"+id, &dom); err != nil {
		fatalf("%v", err)
	}
	return dom
}

func putDomainRoutes(c *client, id string, routes []models.PathRoute) []byte {
	if routes == nil {
		routes = []models.PathRoute{}
	}
	raw, err := c.do(http.MethodPut, "/api/v1/domains/"+id, map[string]interface{}{
		"proxy_config": map[string]interface{}{"routes": routes},
	})
	if err != nil {
		fatalf("%v", err)
	}
	return raw
}

// addPathRoute appends route, refusing a second route with the same match
// and path.
func addPathRoute(routes []models.PathRoute, route models.PathRoute) ([]models.PathRoute, error) {
	for _, p := range routes {
		if p.Match == route.Match && p.Path == route.Path {
			return nil, fmt.Errorf("the domain already has a %s route for %s; remove it first", route.Match, route.Path)
		}
	}
	return append(append([]models.PathRoute(nil), routes...), route), nil
}

// removePathRoute removes the route for path (and match, when given). It
// refuses an ambiguous removal when a prefix and an exact route share the
// path and no match was given.
func removePathRoute(routes []models.PathRoute, match, path string) ([]models.PathRoute, error) {
	var kept []models.PathRoute
	removed := 0
	for _, p := range routes {
		if p.Path == path && (match == "" || p.Match == match) {
			removed++
			continue
		}
		kept = append(kept, p)
	}
	switch {
	case removed == 0:
		return nil, fmt.Errorf("the domain has no route for %s", path)
	case removed > 1:
		return nil, fmt.Errorf("both a prefix and an exact route exist for %s; pass --match", path)
	}
	return kept, nil
}

// --- apikey --------------------------------------------------------------

func cmdAPIKey(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("apikey list", rest, "", nil)
		raw, human, err := apiKeyList(c)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, human)

	case "show":
		c, _, _ := parseClient("apikey show", rest, "", nil)
		raw, human, err := apiKeyShow(c)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, human)

	case "create":
		var name string
		c, fs, _ := parseClient("apikey create", rest, "", func(fs *flag.FlagSet) {
			fs.StringVar(&name, "name", defaultAPIKeyName, "Name of the key; creating \"default\" again replaces its secret")
		})
		raw, human, err := apiKeyCreate(c, name, flagSet(fs, "name"))
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, human)

	case "revoke":
		c, name := parseAPIKeyRevoke(rest)
		raw, human, err := apiKeyRevoke(c, name)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, human)

	default:
		usage("apikey", "list", "create [--name <name>]", "revoke [<name>]", "show")
	}
}

// defaultAPIKeyName is the key the commands act on when no name is given: the
// one key older orchestrators had.
const defaultAPIKeyName = "default"

// parseAPIKeyRevoke parses "apikey revoke [<name>]": the name is optional.
func parseAPIKeyRevoke(args []string) (*client, string) {
	fs := flag.NewFlagSet("apikey revoke", flag.ExitOnError)
	u, k, p, j := registerClientFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err == nil && len(pos) > 1 {
		err = fmt.Errorf("unexpected argument %q (only one key name expected)", pos[1])
	}
	if err != nil {
		fatalf("apikey revoke: %v", err)
	}
	name := ""
	if len(pos) == 1 {
		name = pos[0]
	}
	return clientFromFlags(*u, *k, *p, *j), name
}

// apiKeyRow is one key as GET /api/v1/api-keys lists it.
type apiKeyRow struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Hint       string     `json:"hint"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// errNoNamedKeys says the orchestrator predates named API keys (0.6 and
// older): it has no /api/v1/api-keys, only the single-key /api/v1/api-key.
var errNoNamedKeys = errors.New("this orchestrator has no named API keys")

// listAPIKeys fetches the named keys, or errNoNamedKeys from an orchestrator
// without them.
func listAPIKeys(c *client) ([]byte, []apiKeyRow, error) {
	raw, err := c.get("/api/v1/api-keys")
	if isHTTPStatus(err, http.StatusNotFound) {
		return nil, nil, errNoNamedKeys
	}
	if err != nil {
		return nil, nil, err
	}
	var keys []apiKeyRow
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, nil, fmt.Errorf("reading the key list: %w", err)
	}
	return raw, keys, nil
}

func isHTTPStatus(err error, status int) bool {
	var se *apiStatusError
	return errors.As(err, &se) && se.Status == status
}

// apiKeyList returns the keys as the API lists them and as a table. Against an
// orchestrator without named keys it shows that one key instead.
func apiKeyList(c *client) (raw []byte, human string, err error) {
	raw, keys, err := listAPIKeys(c)
	if errors.Is(err, errNoNamedKeys) {
		return legacyAPIKeyList(c)
	}
	if err != nil {
		return nil, "", err
	}
	if len(keys) == 0 {
		return raw, noAPIKeys, nil
	}
	rows := make([][]string, 0, len(keys))
	for _, k := range keys {
		used := "never"
		if k.LastUsedAt != nil {
			used = k.LastUsedAt.Local().Format("2006-01-02 15:04")
		}
		rows = append(rows, []string{k.Name, k.Hint, k.CreatedAt.Local().Format("2006-01-02 15:04"), used})
	}
	return raw, apiKeyTable(rows), nil
}

const noAPIKeys = "No API keys. Create one with: nurproxy apikey create"

// legacyAPIKeyList shows the single key of an orchestrator without named keys
// (0.6 and older) in the same table; --json keeps that endpoint's shape. It
// does not report when the key was created or last used.
func legacyAPIKeyList(c *client) (raw []byte, human string, err error) {
	raw, err = c.get(legacyAPIKeyPath)
	if err != nil {
		return nil, "", err
	}
	var key struct {
		Exists bool   `json:"exists"`
		Masked string `json:"masked"`
	}
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, "", fmt.Errorf("reading the key: %w", err)
	}
	if !key.Exists {
		return raw, noAPIKeys, nil
	}
	return raw, apiKeyTable([][]string{{defaultAPIKeyName, dash(key.Masked), "-", "-"}}), nil
}

func apiKeyTable(rows [][]string) string {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tKEY\tCREATED\tLAST USED")
	for _, r := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
	return strings.TrimRight(b.String(), "\n")
}

// apiKeyShow reports the "default" key in the shape "apikey show --json" has
// always printed, {"exists": bool, "masked": "<preview>"}, so scripts reading
// it keep working. key_count, the number of named keys, is added when the
// orchestrator has them.
func apiKeyShow(c *client) (raw []byte, human string, err error) {
	raw, err = c.get(legacyAPIKeyPath)
	if err != nil {
		return nil, "", err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, "", fmt.Errorf("reading the key: %w", err)
	}
	if _, keys, err := listAPIKeys(c); err == nil {
		out["key_count"] = len(keys)
	} else if !errors.Is(err, errNoNamedKeys) {
		return nil, "", err
	}
	if raw, err = json.Marshal(out); err != nil {
		return nil, "", err
	}
	return raw, prettyJSON(raw), nil
}

// legacyAPIKeyPath is the single-key endpoint of orchestrators up to 0.6. It
// is only used when /api/v1/api-keys answers 404.
const legacyAPIKeyPath = "/api/v1/api-key"

// apiKeyCreate creates the named key and returns it once. "default" is the
// key scripts have always used: creating it again replaces its secret in one
// step, so the old one works until the new one exists. Any other name must be
// free. named says whether --name was given, which an orchestrator without
// named keys cannot honor.
func apiKeyCreate(c *client, name string, named bool) (raw []byte, human string, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", errors.New("--name must not be empty")
	}
	body := map[string]any{"name": name}
	if name == defaultAPIKeyName {
		body["replace"] = true
	}
	raw, err = c.do(http.MethodPost, "/api/v1/api-keys", body)
	switch {
	case isHTTPStatus(err, http.StatusNotFound):
		if named {
			return nil, "", errors.New("this orchestrator does not support named API keys (it predates them); upgrade it, or run the command without --name")
		}
		if raw, err = c.do(http.MethodPost, legacyAPIKeyPath, nil); err != nil {
			return nil, "", err
		}
	case isHTTPStatus(err, http.StatusConflict):
		return nil, "", fmt.Errorf("an API key named %q already exists; revoke it first (nurproxy apikey revoke %s) or pick another name", name, name)
	case err != nil:
		return nil, "", err
	}
	human = "API key (shown once): " + gjson(raw, "api_key")
	if name != defaultAPIKeyName {
		human = fmt.Sprintf("API key %q (shown once): %s", name, gjson(raw, "api_key"))
	}
	return raw, human, nil
}

// apiKeyRevoke revokes the key with that name ("" = "default"). Revoking a
// default key that does not exist is not an error, as it never was; a name
// that was typed and matches nothing is.
func apiKeyRevoke(c *client, name string) (raw []byte, human string, err error) {
	named := name != ""
	if !named {
		name = defaultAPIKeyName
	}
	_, keys, err := listAPIKeys(c)
	if errors.Is(err, errNoNamedKeys) {
		if name != defaultAPIKeyName {
			return nil, "", errors.New("this orchestrator does not support named API keys (it predates them); it has one key, revoke it with: nurproxy apikey revoke")
		}
		if raw, err = c.del(legacyAPIKeyPath); err != nil {
			return nil, "", err
		}
		return raw, "API key revoked", nil
	}
	if err != nil {
		return nil, "", err
	}
	for _, k := range keys {
		if k.Name != name {
			continue
		}
		if raw, err = c.del(fmt.Sprintf("/api/v1/api-keys/%d", k.ID)); err != nil {
			return nil, "", err
		}
		return raw, fmt.Sprintf("API key %q revoked", name), nil
	}
	if named {
		return nil, "", fmt.Errorf("no API key named %q (see: nurproxy apikey list)", name)
	}
	return []byte(`{"message":"no default API key"}`), "No default API key to revoke", nil
}

// --- auth ----------------------------------------------------------------

func cmdAuth(args []string) {
	action, rest := shift(args)
	switch action {
	case "setup":
		// Bootstrap: sets the admin password on a fresh install. Needs no
		// credentials, so it bypasses the client's auth flow. The password comes
		// from the shared --password / NP_API_PASSWORD flag. The orchestrator
		// asks every setup request for its one-time setup token.
		var token, dataDir *string
		c, _, _ := parseClient("auth setup", rest, "", func(fs *flag.FlagSet) {
			token = fs.String("setup-token", "", "Setup token from the orchestrator log "+envHint("NP_SETUP_TOKEN")+"; left out, it is read from <data-dir>/setup-token")
			dataDir = fs.String("data-dir", "", "Orchestrator data directory to read the setup token from (default: $NP_DATA_DIR or ./data)")
		})
		if c.password == "" {
			fatalf("--password (or NP_API_PASSWORD) is required")
		}
		tok, err := resolveSetupToken(*token, os.Getenv("NP_SETUP_TOKEN"), resolveDataDir(*dataDir))
		if err != nil {
			fatalf("auth setup: %v", err)
		}
		raw, err := c.postNoAuth("/api/v1/auth/setup", setupBody(c.password, tok))
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, "admin password configured — now run: nurproxy apikey create --password <pw>")

	case "status":
		c, _, _ := parseClient("auth status", rest, "", nil)
		st, err := authStatus(c)
		if err != nil {
			fatalf("%v", err)
		}
		printAuthStatus(c, st)

	case "reset-password":
		cmdResetPassword(rest)

	default:
		usage("auth", "setup [--setup-token T | --data-dir DIR]   first-run admin password; the token is read from <data-dir>/setup-token when left out", "status", "reset-password [--data-dir DIR] [--password-stdin]   on the orchestrator host: set a new admin password (asked for when no flag is given)")
	}
}

// setupTokenFileName is the file the orchestrator writes its one-time setup
// token to, inside its data directory.
const setupTokenFileName = "setup-token"

// resolveSetupToken picks the setup token for auth setup: the flag, then
// NP_SETUP_TOKEN, then <dataDir>/setup-token. That file is there when the
// command runs on the orchestrator's host as a user who may read it, which is
// what keeps first-run setup on the host a single command. No token at all is
// not an error here: an orchestrator that is already set up answers 409
// either way, and one that wants a token says where to find it.
func resolveSetupToken(flagVal, envVal, dataDir string) (string, error) {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(envVal); v != "" {
		return v, nil
	}
	path := filepath.Join(dataDir, setupTokenFileName)
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		return strings.TrimSpace(string(raw)), nil
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	default:
		return "", fmt.Errorf("reading %s: %w (pass --setup-token or NP_SETUP_TOKEN instead)", path, err)
	}
}

// setupBody is the auth setup request; setup_token is left out when empty.
func setupBody(password, token string) map[string]string {
	body := map[string]string{"password": password}
	if token != "" {
		body["setup_token"] = token
	}
	return body
}

// postNoAuth performs an unauthenticated POST (for the setup bootstrap).
func (c *client) postNoAuth(path string, body interface{}) ([]byte, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.rawDo(req)
}

// postNoAuthGet performs an unauthenticated GET.
func (c *client) postNoAuthGet(path string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	return c.rawDo(req)
}

func (c *client) rawDo(req *http.Request) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s %s: %s", req.Method, req.URL.Path, apiErrorBytes(resp.StatusCode, data))
	}
	return data, nil
}

// --- shared output helpers ----------------------------------------------

func printZones(c *client, zones []models.Zone) {
	if c.asJSON {
		c.emit(mustJSON(zones), "")
		return
	}
	rows := make([][]string, len(zones))
	for i, z := range zones {
		rows[i] = []string{z.ID, z.Name, z.ProviderID, dash(z.ExternalID)}
	}
	printTable([]string{"ID", "NAME", "PROVIDER", "EXTERNAL_ID"}, rows)
}

// --- tiny utilities ------------------------------------------------------

func shift(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	return args[0], args[1:]
}

func usage(group string, actions ...string) {
	fmt.Fprintf(os.Stderr, "usage: nurproxy %s <action>\n\nactions:\n", group)
	for _, a := range actions {
		fmt.Fprintf(os.Stderr, "  %s %s\n", group, a)
	}
	os.Exit(2)
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func putStr(m map[string]interface{}, key, val string) {
	if val != "" {
		m[key] = val
	}
}

const proxiedFlagHelp = "Cloudflare proxy (orange cloud): on, off, or keep (keep whatever the existing record has; the default)"

// parseProxiedFlag maps --proxied to the API's tri-state value. keep becomes
// JSON null, which the API reads as "not set".
func parseProxiedFlag(v string) interface{} {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "yes":
		return true
	case "off", "false", "no":
		return false
	case "keep", "auto", "unset":
		return nil
	}
	fatalf("--proxied must be on, off or keep (got %q)", v)
	return nil
}

// proxiedCell renders a domain's proxied setting for table output.
func proxiedCell(p *bool) string {
	switch {
	case p == nil:
		return "keep"
	case *p:
		return "on"
	default:
		return "off"
	}
}

func putQuery(q url.Values, key, val string) {
	if val != "" {
		q.Set(key, val)
	}
}

func boolStr(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func mustJSON(v interface{}) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") == nil {
		return buf.String()
	}
	return string(raw)
}

// gjson pulls a top-level string field out of a JSON object response.
func gjson(raw []byte, key string) string {
	var m map[string]interface{}
	if json.Unmarshal(raw, &m) == nil {
		if v, ok := m[key]; ok {
			return fmt.Sprintf("%v", v)
		}
	}
	return ""
}

// readConfigArg returns the inline config or the file contents (- means stdin).
func readConfigArg(inline, file string) []byte {
	if inline != "" {
		return []byte(inline)
	}
	if file != "" {
		return readFileArg(file)
	}
	fatalf("provide --config or --config-file")
	return nil
}

func readFileArg(path string) []byte {
	if path == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			fatalf("reading stdin: %v", err)
		}
		return data
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fatalf("reading %s: %v", path, err)
	}
	return data
}
