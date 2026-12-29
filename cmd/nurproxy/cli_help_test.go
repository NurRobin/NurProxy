package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// helpChildEnv makes the test binary run main() with the arguments in
// helpChildArgs instead of the tests (see TestMain).
const (
	helpChildEnv  = "NP_CLI_HELP_CHILD"
	helpChildArgs = "NP_CLI_HELP_ARGS"
)

// runHelpChild runs `nurproxy <args...>` as a child process of the test
// binary. Each command exits the process on -h, so it cannot run in-process.
func runHelpChild(t *testing.T, args []string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		helpChildEnv+"=1",
		helpChildArgs+"="+strings.Join(args, "\x1f"),
		// Nothing may reach a real orchestrator or data directory.
		"NP_API_URL=http://127.0.0.1:1",
		"NP_API_KEY=", "NP_API_PASSWORD=",
		"NP_DATA_DIR="+t.TempDir(),
	)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("running %v: %v", args, err)
	}
	return out.String(), code
}

// usageActions reads the actions from a group's usage listing
// ("  domain set-cert <id> ..." → "set-cert").
func usageActions(group, out string) []string {
	seen := map[string]bool{}
	var actions []string
	prefix := group + " "
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, prefix))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "-") || seen[fields[0]] {
			continue
		}
		seen[fields[0]] = true
		actions = append(actions, fields[0])
	}
	return actions
}

// TestEverySubcommandHelp parses -h for every subcommand, so a flag defined
// twice (which panics when the FlagSet is built) or a command that does work
// before parsing its flags cannot ship. Groups come from cliGroups and their
// actions from each group's own usage listing, so new commands are covered
// without touching this test.
func TestEverySubcommandHelp(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a process per subcommand")
	}
	groups := []string{"install", "uninstall", "backup", "restore", "permissions", "db version"}
	for g := range cliGroups {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	guide, err := os.ReadFile("../../wiki/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	visited := map[string]bool{}
	var visit func(path []string)
	visit = func(path []string) {
		name := strings.Join(path, " ")
		if visited[name] {
			return
		}
		visited[name] = true
		out, code := runHelpChild(t, append(append([]string{}, path...), "-h"))
		switch {
		case strings.Contains(out, "panic:"):
			t.Errorf("nurproxy %s -h panics:\n%s", name, out)
		case strings.Contains(out, "\nactions:\n"):
			actions := usageActions(name, out)
			if len(actions) == 0 {
				t.Errorf("nurproxy %s: usage lists no actions:\n%s", name, out)
			}
			for _, a := range actions {
				visit(append(append([]string{}, path...), a))
			}
		case code != 0 && code != 2, !strings.Contains(strings.ToLower(out), "usage"):
			t.Errorf("nurproxy %s -h: exit %d without usage:\n%s", name, code, out)
		case cliGroups[path[0]] != nil && !regexp.MustCompile(`(?m)^nurproxy `+regexp.QuoteMeta(name)+`(\s|$)`).Match(guide):
			t.Errorf("wiki/cli.md does not list nurproxy %s", name)
		}
	}
	for _, g := range groups {
		visit(strings.Fields(g))
	}

	t.Logf("parsed -h for %d commands", len(visited))

	// The commands this package once shipped broken or added must be among
	// the ones walked.
	for _, want := range []string{"domain set-cert", "cert download", "cert keep", "config rollback", "settings set", "domain route add"} {
		if !visited[want] {
			t.Errorf("%q was not reached; visited %d commands", want, len(visited))
		}
	}
}

func TestDomainSetCertFlags(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certFile, []byte("CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		args     []string
		wantKeep string // "" = not sent
	}{
		{name: "key-file", args: []string{"--key-file", keyFile}},
		{name: "privkey alias", args: []string{"--privkey", keyFile}},
		{name: "keep", args: []string{"--key-file", keyFile, "--keep"}, wantKeep: "true"},
		{name: "keep off", args: []string{"--key-file", keyFile, "--keep=false"}, wantKeep: "false"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, reqs := newTestServer(t, func(w http.ResponseWriter, r *http.Request, rec *capturedReq) {
				_, _ = w.Write([]byte(`{"expires_at":"2027-01-01T00:00:00Z","keep":false}`))
			})
			args := append([]string{"set-cert", "10", "--cert", certFile, "--url", srv.URL, "--key", "api-token"}, tc.args...)
			cmdDomain(args)
			if len(*reqs) != 1 {
				t.Fatalf("requests = %d, want 1", len(*reqs))
			}
			req := (*reqs)[0]
			if req.method != http.MethodPut || req.path != "/api/v1/domains/10/certificate" || req.auth != "Bearer api-token" {
				t.Errorf("request = %s %s auth %q", req.method, req.path, req.auth)
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(req.body), &body); err != nil {
				t.Fatal(err)
			}
			if body["cert_pem"] != "CERT" || body["key_pem"] != "KEY" {
				t.Errorf("body = %v", body)
			}
			keep, sent := body["keep"]
			if got := map[bool]string{true: fmt.Sprint(keep), false: ""}[sent]; got != tc.wantKeep {
				t.Errorf("keep = %q, want %q", got, tc.wantKeep)
			}
		})
	}
}
