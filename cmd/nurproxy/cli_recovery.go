package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// --- config --------------------------------------------------------------

// configChangeError is the message for a failed rollback or overwrite. The API
// refuses both with 409 "no_domain" for a config that belongs to no domain,
// because NurProxy never pushes such a file to the host; say what to do
// instead of printing the bare API answer.
func configChangeError(cmd, id string, err error) string {
	var se *apiStatusError
	if errors.As(err, &se) && se.Status == http.StatusConflict {
		var body struct {
			Reason string `json:"reason"`
		}
		if json.Unmarshal(se.Body, &body) == nil && body.Reason == "no_domain" {
			return fmt.Sprintf("%s: %s belongs to no domain, so NurProxy cannot change it on the host. "+
				"Edit the file on the host instead; nurproxy config accept %s then keeps the host's version", cmd, id, id)
		}
	}
	return err.Error()
}

// The config commands reach the stored proxy configs (artifacts) from the
// host when the dashboard is unavailable: list them, read a version, roll
// back, and resolve host changes (drift).

func cmdConfig(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		var agentRef string
		var drifted bool
		c, _, _ := parseClient("config list", rest, "", func(fs *flag.FlagSet) {
			fs.StringVar(&agentRef, "agent", "", "Only configs of this agent (ID or name)")
			fs.BoolVar(&drifted, "drifted", false, "Only configs changed on the host")
		})
		q := url.Values{}
		names := newConfigNames(c)
		if agentRef != "" {
			a, err := findAgent(names.agentList, agentRef)
			if err != nil {
				fatalf("config list: %v", err)
			}
			q.Set("agent_id", a.ID)
		}
		if drifted {
			q.Set("drifted", "true")
		}
		path := "/api/v1/artifacts"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		var arts []models.ConfigArtifact
		if err := c.getInto(path, &arts); err != nil {
			fatalf("%v", err)
		}
		if c.asJSON {
			c.emit(mustJSON(arts), "")
			return
		}
		if len(arts) == 0 {
			fmt.Println("no configs")
			return
		}
		rows := make([][]string, len(arts))
		for i, a := range arts {
			rows[i] = []string{a.ID, names.domain(a.DomainID), names.agent(a.AgentID), a.Backend,
				string(a.Source), configState(a), strconv.Itoa(a.LiveVersion), dash(a.Target.Path)}
		}
		printTable([]string{"ID", "DOMAIN", "AGENT", "PROXY", "SOURCE", "STATE", "VERSION", "TARGET"}, rows)

	case "show":
		var version int
		var onHost bool
		c, _, ref := parseClient("config show", rest, "config", func(fs *flag.FlagSet) {
			fs.IntVar(&version, "version", 0, "Print this version instead of the live one")
			fs.BoolVar(&onHost, "host", false, "Print the content the host changed it to (only while changed on the host)")
		})
		art := resolveArtifact(c, ref)
		if onHost {
			if art.DriftContent == "" {
				fatalf("config show: no host change captured for %s", art.ID)
			}
			fmt.Print(withNewline(art.DriftContent))
			return
		}
		if version == 0 {
			if c.asJSON {
				c.emit(mustJSON(art), "")
				return
			}
			fmt.Print(withNewline(art.Content))
			if art.Drifted && art.DriftContent != "" {
				fmt.Fprintf(os.Stderr, "note: the host has a different version; see it with: nurproxy config show --host %s\n", art.ID)
			}
			return
		}
		for _, v := range artifactVersions(c, art.ID) {
			if v.Version == version {
				if c.asJSON {
					c.emit(mustJSON(v), "")
					return
				}
				fmt.Print(withNewline(v.Content))
				return
			}
		}
		fatalf("config show: %s has no version %d (see: nurproxy config history %s)", art.ID, version, art.ID)

	case "history":
		c, _, ref := parseClient("config history", rest, "config", nil)
		art := resolveArtifact(c, ref)
		names := newConfigNames(c)
		versions := artifactVersions(c, art.ID)
		if c.asJSON {
			c.emit(mustJSON(versions), "")
			return
		}
		rows := make([][]string, len(versions))
		for i, v := range versions {
			ver := strconv.Itoa(v.Version)
			if v.Version == art.LiveVersion {
				ver += " (live)"
			}
			rows[i] = []string{ver, v.CreatedAt.Local().Format("2006-01-02 15:04"), string(v.Source), names.actor(v.Actor), versionNoteText(v.Note)}
		}
		printTable([]string{"VERSION", "WRITTEN", "SOURCE", "BY", "NOTE"}, rows)

	case "rollback":
		c, _, pos := parseClientArgs("config rollback", rest, []string{"config", "version"}, nil)
		version, err := strconv.Atoi(pos[1])
		if err != nil || version <= 0 {
			fatalf("config rollback: version must be a positive number, got %q", pos[1])
		}
		art := resolveArtifact(c, pos[0])
		raw, err := c.do(http.MethodPost, "/api/v1/artifacts/"+url.PathEscape(art.ID)+"/rollback", map[string]int{"version": version})
		if err != nil {
			fatalf("%s", configChangeError("config rollback", art.ID, err))
		}
		msg := fmt.Sprintf("%s: version %d restored as version %s; pushing to the agent", art.ID, version, gjson(raw, "version"))
		if art.DomainID != nil {
			msg += "\nthe config is now manual: the domain's settings apply again after: nurproxy config reset " + art.ID
		}
		c.emit(raw, msg)

	case "accept", "keep":
		c, _, ref := parseClient("config accept", rest, "config", nil)
		art := resolveArtifact(c, ref)
		if !art.Drifted {
			fatalf("config accept: %s has no host change to keep", art.ID)
		}
		raw, err := c.do(http.MethodPost, "/api/v1/artifacts/"+url.PathEscape(art.ID)+"/accept", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, fmt.Sprintf("%s: host change kept as version %s", art.ID, gjson(raw, "version")))

	case "overwrite", "reject":
		c, _, ref := parseClient("config overwrite", rest, "config", nil)
		art := resolveArtifact(c, ref)
		if !art.Drifted {
			fatalf("config overwrite: %s has no host change to overwrite", art.ID)
		}
		raw, err := c.do(http.MethodPost, "/api/v1/artifacts/"+url.PathEscape(art.ID)+"/reject", nil)
		if err != nil {
			fatalf("%s", configChangeError("config overwrite", art.ID, err))
		}
		c.emit(raw, fmt.Sprintf("%s: host change overwritten with version %d; pushing to the agent", art.ID, art.LiveVersion))

	case "reset":
		c, _, ref := parseClient("config reset", rest, "config", nil)
		art := resolveArtifact(c, ref)
		if art.DomainID == nil {
			fatalf("config reset: %s belongs to no domain, so there are no settings to reset to", art.ID)
		}
		raw, err := c.do(http.MethodPost, "/api/v1/artifacts/"+url.PathEscape(art.ID)+"/reset-to-model", nil)
		if err != nil {
			fatalf("%v", err)
		}
		c.emit(raw, fmt.Sprintf("%s: generated from the domain's settings again (version %s); pushing to the agent", art.ID, gjson(raw, "version")))

	default:
		usage("config", "list [--agent ID] [--drifted]",
			"show <config> [--version N | --host]   print the live config, an older version, or the host's change",
			"history <config>",
			"rollback <config> <version>   make an older version live again",
			"accept <config>   keep the change made on the host",
			"overwrite <config>   replace the host change with the live version",
			"reset <config>   generate the config from the domain's settings again")
	}
}

// configState is the STATE column: live, applying, apply failed, or changed
// on host.
func configState(a models.ConfigArtifact) string {
	switch {
	case a.Drifted:
		return "changed on host"
	case a.ApplyState == "apply_failed":
		return "apply failed"
	case a.ApplyState == "":
		return "-"
	}
	return string(a.ApplyState)
}

// versionNoteText renders a stored version note ("rollback?pinned=1&version=3")
// as a short English phrase. Unknown or plain-text notes pass through.
func versionNoteText(note string) string {
	code, query, _ := strings.Cut(note, "?")
	params, _ := url.ParseQuery(query)
	var text string
	switch code {
	case "raw_edit":
		text = "edited by hand"
	case "accept_drift", "bulk_accept_drift":
		text = "host change kept"
	case "rollback":
		text = "restored version " + params.Get("version")
	case "reset_to_model":
		text = "reset to settings"
	case "adopted":
		text = "taken over from the host"
	default:
		return dash(note)
	}
	if params.Get("pinned") == "1" {
		text += " (now manual)"
	}
	return text
}

// configNames resolves agent and domain IDs to names for the config tables.
type configNames struct {
	agentList []models.Agent
	agents    map[string]string
	domains   map[int64]string
}

func newConfigNames(c *client) configNames {
	n := configNames{agents: map[string]string{}, domains: map[int64]string{}}
	if c.getInto("/api/v1/agents", &n.agentList) == nil {
		for _, a := range n.agentList {
			n.agents[a.ID] = a.Name
		}
	}
	var domains []models.Domain
	if c.getInto("/api/v1/domains", &domains) == nil {
		zones := zoneNames(c)
		for _, d := range domains {
			if z, ok := zones[d.ZoneID]; ok {
				n.domains[d.ID] = d.FQDN(z)
			} else {
				n.domains[d.ID] = d.Subdomain
			}
		}
	}
	return n
}

func (n configNames) agent(id string) string {
	if name := n.agents[id]; name != "" {
		return name
	}
	return dash(id)
}

// actor shows "agent:<id>" as "agent edge1".
func (n configNames) actor(a string) string {
	if id, ok := strings.CutPrefix(a, "agent:"); ok {
		return "agent " + n.agent(id)
	}
	return dash(a)
}

func (n configNames) domain(id *int64) string {
	if id == nil {
		return "-"
	}
	if name := n.domains[*id]; name != "" {
		return name
	}
	return strconv.FormatInt(*id, 10)
}

// resolveArtifact finds a config by its ID or by the domain it serves (name
// or numeric ID). A domain with configs on several agents must be named by
// config ID.
func resolveArtifact(c *client, ref string) models.ConfigArtifact {
	var arts []models.ConfigArtifact
	if err := c.getInto("/api/v1/artifacts", &arts); err != nil {
		fatalf("%v", err)
	}
	for _, a := range arts {
		if a.ID == ref {
			return a
		}
	}
	names := newConfigNames(c)
	want := strings.ToLower(strings.TrimSuffix(ref, "."))
	var hits []models.ConfigArtifact
	for _, a := range arts {
		if a.DomainID == nil {
			continue
		}
		if strings.ToLower(names.domains[*a.DomainID]) == want || strconv.FormatInt(*a.DomainID, 10) == want {
			hits = append(hits, a)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0]
	case 0:
		fatalf("no config %q (see: nurproxy config list)", ref)
	}
	ids := make([]string, len(hits))
	for i, a := range hits {
		ids[i] = a.ID + " (" + names.agent(a.AgentID) + ")"
	}
	fatalf("%s has a config on several agents, name one: %s", ref, strings.Join(ids, ", "))
	return models.ConfigArtifact{}
}

func artifactVersions(c *client, id string) []models.ConfigArtifactVersion {
	var versions []models.ConfigArtifactVersion
	if err := c.getInto("/api/v1/artifacts/"+url.PathEscape(id)+"/versions", &versions); err != nil {
		fatalf("%v", err)
	}
	return versions
}

func withNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// --- settings ------------------------------------------------------------

// The settings commands use GET /settings and PUT /settings/{key}; the
// orchestrator's allow-list decides which keys can be set and validates the
// value, so the CLI cannot write anything the dashboard could not.

type settingRow struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	IsSet *bool  `json:"is_set"`
}

func cmdSettings(args []string) {
	action, rest := shift(args)
	switch action {
	case "list":
		c, _, _ := parseClient("settings list", rest, "", nil)
		settings := fetchSettings(c)
		if c.asJSON {
			c.emit(mustJSON(settings), "")
			return
		}
		rows := make([][]string, len(settings))
		for i, s := range settings {
			rows[i] = []string{s.Key, settingValue(s)}
		}
		printTable([]string{"KEY", "VALUE"}, rows)

	case "get":
		c, _, key := parseClient("settings get", rest, "key", nil)
		for _, s := range fetchSettings(c) {
			if s.Key == key {
				c.emit(mustJSON(s), settingValue(s))
				return
			}
		}
		fatalf("%s is not set; the built-in default applies", key)

	case "set":
		c, _, pos := parseClientArgs("settings set", rest, []string{"key", "value (- reads it from stdin)"}, nil)
		key, value := pos[0], pos[1]
		if value == "-" {
			value = readStdinLine()
		}
		raw, err := c.do(http.MethodPut, "/api/v1/settings/"+url.PathEscape(key), map[string]string{"value": value})
		if err != nil {
			fatalf("%v", err)
		}
		shown := gjson(raw, "value")
		if shown == "" {
			shown = "(hidden)"
			if value == "" {
				shown = "(cleared)"
			}
		}
		c.emit(raw, key+" = "+shown)

	default:
		usage("settings", "list", "get <key>",
			"set <key> <value>   only keys the dashboard can change; - reads the value from stdin (for secrets)")
	}
}

func fetchSettings(c *client) []settingRow {
	var settings []settingRow
	if err := c.getInto("/api/v1/settings", &settings); err != nil {
		fatalf("%v", err)
	}
	sort.Slice(settings, func(i, j int) bool { return settings[i].Key < settings[j].Key })
	return settings
}

// settingValue shows a write-only setting as set/unset, never its value.
func settingValue(s settingRow) string {
	if s.IsSet != nil {
		if *s.IsSet {
			return "(set, hidden)"
		}
		return "(not set)"
	}
	if s.Value == "" {
		return `""`
	}
	return s.Value
}

// readStdinLine reads one value from stdin without its trailing newline, so
// a secret never has to appear on the command line or in shell history.
func readStdinLine() string {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		fatalf("reading value from stdin: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}
