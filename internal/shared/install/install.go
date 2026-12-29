// Package install provides native service installation for the NurProxy
// orchestrator and agent across operating systems. A Service describes the
// daemon in OS-neutral terms; a Manager (systemd, launchd, OpenRC, or FreeBSD
// rc.d) renders the host's service definition and wires it in. Detect() picks
// the right Manager for the running host.
//
// The render functions (RenderUnit/RenderEnv/RenderPlist/RenderOpenRC/
// RenderRCd) are pure and unit-tested; the Manager Install/Uninstall methods
// perform the privileged filesystem and service actions and require root.
package install

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
)

func ParseEnvironmentDataDir(r io.Reader) (string, bool, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var logical string
	continuing := false
	var value string
	found := false
	for scanner.Scan() {
		line := scanner.Text()
		for _, ch := range line {
			if ch < 0x20 && ch != '\t' {
				return "", false, fmt.Errorf("EnvironmentFile contains a control character")
			}
		}
		logical += line
		if hasUnescapedTrailingBackslash(logical) {
			logical = logical[:len(logical)-1]
			continuing = true
			continue
		}
		continuing = false
		parsed, ok, err := parseEnvironmentDataDirLine(logical)
		logical = ""
		if err != nil {
			return "", false, err
		}
		if !ok {
			continue
		}
		if found {
			return "", false, fmt.Errorf("NP_DATA_DIR is defined more than once")
		}
		value, found = parsed, true
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	if continuing {
		return "", false, fmt.Errorf("NP_DATA_DIR has an unterminated continuation")
	}
	return value, found, nil
}

func hasUnescapedTrailingBackslash(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func parseEnvironmentDataDirLine(line string) (string, bool, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return "", false, nil
	}
	eq := strings.IndexByte(trimmed, '=')
	if eq < 0 {
		if strings.TrimSpace(trimmed) == "NP_DATA_DIR" {
			return "", true, fmt.Errorf("NP_DATA_DIR is missing =")
		}
		return "", false, nil
	}
	if strings.TrimSpace(trimmed[:eq]) != "NP_DATA_DIR" {
		return "", false, nil
	}
	raw := strings.TrimSpace(trimmed[eq+1:])
	if raw == "" {
		return "", true, fmt.Errorf("NP_DATA_DIR is empty")
	}
	quote := byte(0)
	if raw[0] == '\'' || raw[0] == '"' {
		quote = raw[0]
		raw = raw[1:]
	}
	var b strings.Builder
	closed := quote == 0
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 && ch == quote {
			if strings.TrimSpace(raw[i+1:]) != "" {
				return "", true, fmt.Errorf("NP_DATA_DIR has trailing characters after quote")
			}
			closed = true
			break
		}
		if ch == '\\' && quote != '\'' {
			i++
			if i >= len(raw) {
				return "", true, fmt.Errorf("NP_DATA_DIR has a trailing escape")
			}
			ch = raw[i]
		}
		if quote == 0 && (ch == '\'' || ch == '"') {
			return "", true, fmt.Errorf("NP_DATA_DIR has misplaced quoting")
		}
		if ch < 0x20 || ch == 0x7f {
			return "", true, fmt.Errorf("NP_DATA_DIR contains a control character")
		}
		b.WriteByte(ch)
	}
	if !closed {
		return "", true, fmt.Errorf("NP_DATA_DIR has an unterminated quote")
	}
	return b.String(), true, nil
}

// AgentCapabilities contains the only privilege retained by the unprivileged
// network-facing agent. It is needed solely when the bundled Caddy child binds
// ports 80/443. Existing nginx/apache mutation, validation and reload are typed
// root-helper transactions; the main agent never receives DAC/CHOWN bypasses.
var AgentCapabilities = []string{"CAP_NET_BIND_SERVICE"}

// Service describes a NurProxy service to install. The same descriptor is
// consumed by every Manager; fields without meaning on a given OS are ignored.
type Service struct {
	Name        string   // unit base name, e.g. "nurproxy" -> nurproxy.service
	Description string   // human-readable description
	BinaryPath  string   // absolute path to the executable
	Args        []string // extra ExecStart arguments
	User        string   // service user (e.g. "root")
	Group       string   // optional primary service group (systemd)
	// SupplementaryGroups are extra groups of the service process (systemd
	// SupplementaryGroups=). Every group named here must exist on the host,
	// or systemd refuses to start the unit.
	SupplementaryGroups []string
	DataDir             string            // data directory (made ReadWritePaths)
	WritePaths          []string          // extra ReadWritePaths to punch through ProtectSystem=strict (e.g. proxy config/log/cache trees); prefix an entry with "-" to ignore it when absent
	AfterUnits          []string          // additional systemd ordering dependencies
	WantsUnits          []string          // additional weak systemd dependencies
	EnvFile             string            // optional EnvironmentFile path (systemd)
	Env                 map[string]string // environment variables for the service
	// UnitEnvironment are Environment= assignments written into the systemd
	// unit itself (not the EnvironmentFile), e.g. "NP_INSTANCE=%i" in a
	// template unit. Other service managers ignore them.
	UnitEnvironment []string
	ConfigFile      string   // optional extra config file to write (e.g. agent.yaml)
	ConfigData      string   // contents of ConfigFile
	Capabilities    []string // ambient capabilities, e.g. CAP_NET_BIND_SERVICE (systemd-only)
	PrivateData     bool     // owner-only data dir (orchestrator); agent defaults retain service-user layout
	// CreateUser creates User and a group of the same name as system accounts
	// when they are missing. Without it a missing user fails the install.
	CreateUser bool
	// RootDir is a directory above DataDir that must belong to root and let
	// User pass through; it is created or corrected before DataDir.
	RootDir string
	// DataEntries limits what a purge removes to these entries of DataDir,
	// for a directory shared with other services; nil removes all of it.
	DataEntries []string
}

// fprintf writes progress to the caller's writer; output errors are non-fatal.
func fprintf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// UnitPath is where the systemd unit is written.
func (s Service) UnitPath() string {
	return filepath.Join("/etc/systemd/system", s.Name+".service")
}

// sortedKeys returns the keys of m in ascending order for deterministic output.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RenderUnit renders a hardened systemd unit for the service. Output is
// deterministic so it can be diffed and tested.
func RenderUnit(s Service) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	w("[Unit]\n")
	w("Description=%s\n", s.Description)
	w("After=network-online.target")
	for _, unit := range s.AfterUnits {
		w(" %s", unit)
	}
	w("\n")
	w("Wants=network-online.target")
	for _, unit := range s.WantsUnits {
		w(" %s", unit)
	}
	w("\n\n")

	w("[Service]\n")
	w("Type=simple\n")
	if s.User != "" {
		w("User=%s\n", s.User)
	}
	if s.Group != "" {
		w("Group=%s\n", s.Group)
	}
	if len(s.SupplementaryGroups) > 0 {
		w("SupplementaryGroups=%s\n", strings.Join(s.SupplementaryGroups, " "))
	}
	if s.EnvFile != "" {
		w("EnvironmentFile=%s\n", s.EnvFile)
	}
	for _, assignment := range s.UnitEnvironment {
		w("Environment=%s\n", assignment)
	}
	execStart := s.BinaryPath
	if len(s.Args) > 0 {
		execStart += " " + strings.Join(s.Args, " ")
	}
	w("ExecStart=%s\n", execStart)
	w("Restart=on-failure\n")
	w("RestartSec=5\n")
	w("UMask=0077\n")

	// Security hardening.
	w("NoNewPrivileges=true\n")
	w("ProtectSystem=strict\n")
	w("ProtectHome=true\n")
	w("PrivateTmp=true\n")
	w("ProtectControlGroups=true\n")
	w("ProtectKernelTunables=true\n")
	if s.DataDir != "" {
		w("ReadWritePaths=%s\n", s.DataDir)
	}
	// Proxy backends (nginx/apache/caddy) edit config under /etc and reload, which
	// writes log/cache/runtime files — all read-only under ProtectSystem=strict.
	// Punch exactly those trees through; the caller prefixes each with "-" so a
	// path absent on this host is ignored rather than failing the unit's start.
	if len(s.WritePaths) > 0 {
		w("ReadWritePaths=%s\n", strings.Join(s.WritePaths, " "))
	}
	if len(s.Capabilities) > 0 {
		caps := strings.Join(s.Capabilities, " ")
		w("AmbientCapabilities=%s\n", caps)
		w("CapabilityBoundingSet=%s\n", caps)
	}
	w("\n[Install]\n")
	w("WantedBy=multi-user.target\n")

	return b.String()
}

// ProxyNoProxy is the NO_PROXY value written next to a --proxy setting, so
// loopback traffic (Caddy admin API, local health checks) never takes the proxy.
const ProxyNoProxy = "localhost,127.0.0.1,::1"

// ReadProxyFlag returns the proxy URL for a --proxy flag value. "-" reads it as
// one line from stdin, so a URL with a password stays out of the process list.
// It reads byte by byte to leave the rest of stdin to later prompts.
func ReadProxyFlag(value string, stdin io.Reader) (string, error) {
	if value != "-" {
		return value, nil
	}
	const maxLen = 4096
	var line []byte
	buf := make([]byte, 1)
	for len(line) <= maxLen {
		n, err := stdin.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			line = append(line, buf[0])
			continue
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("reading the proxy URL from stdin: %w", err)
		}
	}
	if len(line) > maxLen {
		return "", errors.New("the proxy URL on stdin is too long")
	}
	raw := strings.TrimSpace(string(line))
	if raw == "" {
		return "", errors.New("no proxy URL on stdin")
	}
	return raw, nil
}

// ProxyEnv validates an outbound proxy URL given with --proxy and returns the
// environment the service needs to use it: HTTPS_PROXY, HTTP_PROXY and
// NO_PROXY. Go's default HTTP transport reads these variables. An empty raw
// value returns nil, so callers can merge the result unconditionally.
func ProxyEnv(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f || strings.ContainsRune("\"'\\$`", r) {
			return nil, errors.New("proxy URL contains whitespace, a control character or one of \" ' \\ $ ` (percent-encode them in the user name or password)")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Error repeats the input, which may carry a password.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("proxy URL is invalid: %w", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("proxy URL needs a scheme of http, https, socks5 or socks5h (e.g. http://proxy.example.com:3128)")
	}
	if u.Hostname() == "" {
		return nil, errors.New("proxy URL has no host")
	}
	return map[string]string{
		"HTTPS_PROXY": raw,
		"HTTP_PROXY":  raw,
		"NO_PROXY":    ProxyNoProxy,
	}, nil
}

// RenderEnv renders an EnvironmentFile body with keys sorted for stable output.
func RenderEnv(env map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(env) {
		fmt.Fprintf(&b, "%s=%s\n", k, env[k])
	}
	return b.String()
}

func RenderDataDirDropIn(dataDir string) (string, error) {
	if !filepath.IsAbs(dataDir) || filepath.Clean(dataDir) != dataDir || dataDir == string(filepath.Separator) {
		return "", fmt.Errorf("data dir must be a canonical absolute non-root path")
	}
	for _, r := range dataDir {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '.' || r == '_' || r == '-' {
			continue
		}
		return "", fmt.Errorf("data dir contains an unsafe character")
	}
	for _, blocked := range []string{"/home", "/root", "/tmp", "/var/tmp", "/proc", "/sys", "/dev", "/run/user"} {
		if dataDir == blocked || strings.HasPrefix(dataDir, blocked+"/") {
			return "", fmt.Errorf("data dir %s is inaccessible under the packaged service sandbox", dataDir)
		}
	}
	return "[Service]\nReadWritePaths=\nReadWritePaths=" + dataDir + "\n", nil
}

func WriteDataDirDropIn(path, dataDir string) error {
	body, err := RenderDataDirDropIn(dataDir)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating drop-in directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".data-dir.conf-*")
	if err != nil {
		return fmt.Errorf("creating data-dir drop-in: %w", err)
	}
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if _, err := tmp.WriteString(body); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("installing data-dir drop-in: %w", err)
	}
	committed = true
	return nil
}

// runTool runs an external service tool (systemctl, launchctl, rc-service,
// sysrc, …), streaming output. It is a no-op with a warning when the tool
// isn't present, so installs proceed up to the point of service activation on
// hosts without it.
func runTool(out io.Writer, bin string, args ...string) error {
	path, err := exec.LookPath(bin)
	if err != nil {
		fprintf(out, "! %s not found — skipping '%s %s' (configure the service manually)\n", bin, bin, strings.Join(args, " "))
		return nil
	}
	cmd := exec.Command(path, args...)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return nil
}

// systemctl runs a systemctl command, streaming output.
func systemctl(out io.Writer, args ...string) error { return runTool(out, "systemctl", args...) }

// WriteEnvFile replaces path with env (mode 0640, whatever mode it had, since
// it can hold a proxy password) and creates the parent directory. When root
// writes it and group exists, that group can read it. Used by the agent's `setup` command to fill an already-installed unit's
// EnvironmentFile without rewriting the unit itself.
func WriteEnvFile(path string, env map[string]string, group string, out io.Writer) error {
	dir, _, err := dataperms.OpenServiceDir(filepath.Dir(path), true)
	if err != nil {
		return fmt.Errorf("creating config dir: %w", err)
	}
	defer dir.Close()
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid = 0
		if g, err := user.LookupGroup(group); err == nil {
			if n, err := strconv.Atoi(g.Gid); err == nil {
				gid = n
			}
		}
	}
	if err := dir.ReplaceFile(filepath.Base(path), []byte(RenderEnv(env)), 0o640, uid, gid); err != nil {
		return fmt.Errorf("writing env file %s: %w", path, err)
	}
	fprintf(out, "• env file %s\n", path)
	return nil
}

// EnableService daemon-reloads systemd and enables+starts the named unit. It is
// the activation half of an install for a unit that already exists on disk.
func EnableService(name string, out io.Writer) error {
	if err := systemctl(out, "daemon-reload"); err != nil {
		return err
	}
	if err := systemctl(out, "enable", "--now", name); err != nil {
		return err
	}
	fprintf(out, "✓ %s enabled and started. Logs: journalctl -u %s -f\n", name, name)
	return nil
}
