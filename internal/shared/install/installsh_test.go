package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// curlStub stands in for curl: it looks the URL up in $STUB_ROUTES
// ("<url> <exit> <http_code> <redirect|-> <body|->" per line), copies the body
// to -o, answers -w with the code and redirect like curl does, logs the URL to
// $STUB_LOG, all arguments to $STUB_LOG.args and the https_proxy variable to
// $STUB_LOG.proxy, and exits with the routed code. Unknown URLs get HTTP 404 (exit 22).
const curlStub = `#!/bin/sh
out=""; fmt=""; url=""
echo "$*" >> "$STUB_LOG.args"
[ -z "${https_proxy:-}" ] || echo "$https_proxy" >> "$STUB_LOG.proxy"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) fmt="$2"; shift 2 ;;
    --connect-timeout) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
echo "$url" >> "$STUB_LOG"
line="$(awk -v u="$url" '$1 == u' "$STUB_ROUTES")"
[ -n "$line" ] || line="$url 22 404 - -"
set -- $line
rc="$2"; code="$3"; redir="$4"; body="$5"
[ "$redir" = "-" ] && redir=""
if [ "$rc" = 0 ] && [ "$body" != "-" ] && [ -n "$out" ]; then cp "$body" "$out"; fi
[ "$rc" = 0 ] || redir=""
if [ -n "$fmt" ]; then
  printf '%s' "$fmt" | sed -e "s|%{http_code}|$code|" -e "s|%{redirect_url}|$redir|"
fi
exit "$rc"
`

type curlRoute struct {
	url, redirect, body string
	exit, code          int
}

type installShRun struct {
	stdout, stderr string
	urls           []string
	proxies        []string // https_proxy of each curl call that had one
	args           string   // all curl command lines
	err            error
}

// runInstallSh runs the given install.sh snippet after the script's own
// network functions, with curl replaced by curlStub. Nothing reaches the
// network.
func runInstallSh(t *testing.T, routes []curlRoute, env map[string]string, snippet string) installShRun {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte(curlStub), 0o755); err != nil {
		t.Fatal(err)
	}
	var table strings.Builder
	for _, r := range routes {
		redirect, body := r.redirect, r.body
		if redirect == "" {
			redirect = "-"
		}
		if body == "" {
			body = "-"
		}
		fmt.Fprintf(&table, "%s %d %d %s %s\n", r.url, r.exit, r.code, redirect, body)
	}
	routesFile := filepath.Join(dir, "routes")
	logFile := filepath.Join(dir, "log")
	if err := os.WriteFile(routesFile, []byte(table.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o755); err != nil {
		t.Fatal(err)
	}

	defs := scriptFunctions(t, filepath.Join("..", "..", "..", "scripts", "install.sh"),
		"fetch", "resolve_release", "fetch_checksums", "verify_checksum", "install_binary")
	script := `err() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
` + defs + snippet

	cmd := exec.Command(sh, "-euc", script, "install.sh")
	cmd.Env = []string{
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STUB_ROUTES=" + routesFile,
		"STUB_LOG=" + logFile,
		"tmp=" + tmp,
		"REPO=o/r",
		"VERSION=latest",
		"CHANNEL=stable",
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	run := installShRun{err: cmd.Run(), stdout: stdout.String(), stderr: stderr.String()}
	if log, err := os.ReadFile(logFile); err == nil {
		run.urls = strings.Fields(string(log))
	}
	if log, err := os.ReadFile(logFile + ".proxy"); err == nil {
		run.proxies = strings.Fields(string(log))
	}
	if log, err := os.ReadFile(logFile + ".args"); err == nil {
		run.args = string(log)
	}
	return run
}

func noGitHubAPI(t *testing.T, urls []string) {
	t.Helper()
	for _, u := range urls {
		if strings.Contains(u, "api.github.com") {
			t.Errorf("installer called the GitHub API: %s", u)
		}
	}
}

func TestInstallShResolvesLatestFromRedirect(t *testing.T) {
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 302, redirect: "https://github.com/o/r/releases/tag/v1.2.3"},
	}, nil, `resolve_release; echo "TAG=$TAG REL=$REL_VERSION URL=$RELEASE_URL"`)
	if run.err != nil {
		t.Fatalf("resolve failed: %v\n%s%s", run.err, run.stdout, run.stderr)
	}
	want := "TAG=v1.2.3 REL=1.2.3 URL=https://github.com/o/r/releases/download/v1.2.3"
	if !strings.Contains(run.stdout, want) {
		t.Errorf("stdout lacks %q:\n%s", want, run.stdout)
	}
	noGitHubAPI(t, run.urls)
}

func TestInstallShLatestWithoutReleaseFails(t *testing.T) {
	// A repository without releases redirects /releases/latest to /releases.
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 302, redirect: "https://github.com/o/r/releases"},
	}, nil, `resolve_release; echo "TAG=$TAG"`)
	if run.err == nil {
		t.Fatalf("resolve succeeded without a release:\n%s", run.stdout)
	}
	if !strings.Contains(run.stderr, "could not determine the latest release of o/r") {
		t.Errorf("stderr lacks the reason:\n%s", run.stderr)
	}
}

func TestInstallShExplicitVersionNeedsNoLookup(t *testing.T) {
	for _, version := range []string{"v0.8.0", "0.8.0"} {
		t.Run(version, func(t *testing.T) {
			run := runInstallSh(t, nil, map[string]string{"VERSION": version},
				`resolve_release; echo "TAG=$TAG REL=$REL_VERSION"`)
			if run.err != nil {
				t.Fatalf("resolve failed: %v\n%s", run.err, run.stderr)
			}
			if !strings.Contains(run.stdout, "TAG=v0.8.0 REL=0.8.0") {
				t.Errorf("unexpected resolution:\n%s", run.stdout)
			}
			if len(run.urls) != 0 {
				t.Errorf("explicit version made requests: %v", run.urls)
			}
		})
	}
}

func TestInstallShNightlyResolvesTagThroughAPI(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "releases.json")
	if err := os.WriteFile(list, []byte(`[{"tag_name": "v0.9.0-nightly.20261222.7"},{"tag_name": "v0.8.0"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	run := runInstallSh(t, []curlRoute{
		{url: "https://api.github.com/repos/o/r/releases?per_page=50", code: 200, body: list},
	}, map[string]string{"CHANNEL": "nightly"}, `resolve_release; echo "TAG=$TAG REL=$REL_VERSION"`)
	if run.err != nil {
		t.Fatalf("resolve failed: %v\n%s", run.err, run.stderr)
	}
	if !strings.Contains(run.stdout, "TAG=v0.9.0-nightly.20261222.7 REL=0.9.0-nightly.20261222.7") {
		t.Errorf("unexpected resolution:\n%s", run.stdout)
	}
}

// releaseFixture writes a goreleaser-shaped archive holding comp and a
// matching checksums.txt, and returns their paths.
func releaseFixture(t *testing.T, comp, asset string) (archive, sums string) {
	t.Helper()
	return releaseFixtureWith(t, comp, asset, "#!/bin/sh\necho fake\n")
}

// releaseFixtureWith is releaseFixture with the binary's script given.
func releaseFixtureWith(t *testing.T, comp, asset, script string) (archive, sums string) {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte(script)
	if err := tw.WriteHeader(&tar.Header{Name: comp, Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archive = filepath.Join(dir, asset)
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	sums = filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sums, []byte(hex.EncodeToString(sum[:])+"  "+asset+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return archive, sums
}

func TestInstallShInstallsFromReleaseDownloads(t *testing.T) {
	sha := "sha256sum"
	if _, err := exec.LookPath(sha); err != nil {
		sha = "shasum -a 256"
		if _, err := exec.LookPath("shasum"); err != nil {
			t.Skip("no sha256sum or shasum on PATH")
		}
	}
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on PATH")
	}
	const asset = "nurproxy-agent_1.2.3_linux_armv7.tar.gz"
	archive, sums := releaseFixture(t, "nurproxy-agent", asset)
	base := "https://github.com/o/r/releases/download/v1.2.3/"
	installDir := t.TempDir()
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 302, redirect: "https://github.com/o/r/releases/tag/v1.2.3"},
		{url: base + asset, code: 200, body: archive},
		{url: base + "checksums.txt", code: 200, body: sums},
	}, map[string]string{"INSTALL_DIR": installDir, "SHA256": sha},
		`os=linux; arch=armv7; SUDO=""; resolve_release; install_binary nurproxy-agent`)
	if run.err != nil {
		t.Fatalf("install failed: %v\n%s%s", run.err, run.stdout, run.stderr)
	}
	if _, err := os.Stat(filepath.Join(installDir, "nurproxy-agent")); err != nil {
		t.Errorf("binary not installed: %v", err)
	}
	wantURLs := []string{"https://github.com/o/r/releases/latest", base + asset, base + "checksums.txt"}
	if strings.Join(run.urls, " ") != strings.Join(wantURLs, " ") {
		t.Errorf("requests = %v, want %v", run.urls, wantURLs)
	}
	noGitHubAPI(t, run.urls)
}

func TestInstallShNamesTheNetworkFailure(t *testing.T) {
	const latest = "https://github.com/o/r/releases/latest"
	tests := []struct {
		name  string
		route curlRoute
		env   map[string]string
		want  string
		hint  string
	}{
		{name: "dns", route: curlRoute{url: latest, exit: 6}, want: "could not resolve github.com: DNS lookup failed (curl exit 6)"},
		{name: "connect", route: curlRoute{url: latest, exit: 7}, want: "could not connect to github.com"},
		{name: "timeout", route: curlRoute{url: latest, exit: 28}, want: "timed out talking to github.com"},
		{name: "tls", route: curlRoute{url: latest, exit: 35}, want: "TLS handshake or certificate check with github.com failed (curl exit 35)"},
		{name: "tls certificate", route: curlRoute{url: latest, exit: 60}, want: "(curl exit 60)"},
		{name: "http status", route: curlRoute{url: latest, exit: 22, code: 503}, want: latest + " answered HTTP 503"},
		{name: "unknown", route: curlRoute{url: latest, exit: 56}, want: "failed (curl exit 56)"},
		{name: "proxy already set", route: curlRoute{url: latest, exit: 7}, env: map[string]string{"HTTPS_PROXY": "http://proxy.invalid:3128"},
			want: "could not connect to github.com", hint: "HTTPS_PROXY is set; check that the proxy is reachable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := runInstallSh(t, []curlRoute{tt.route}, tt.env, `resolve_release; echo resolved`)
			if run.err == nil {
				t.Fatalf("resolve succeeded:\n%s", run.stdout)
			}
			if !strings.Contains(run.stderr, tt.want) {
				t.Errorf("stderr lacks %q:\n%s", tt.want, run.stderr)
			}
			hint := tt.hint
			if hint == "" {
				hint = "behind a proxy? run again with --proxy http://<proxy>:<port>"
			}
			if !strings.Contains(run.stderr, hint) {
				t.Errorf("stderr lacks the proxy hint %q:\n%s", hint, run.stderr)
			}
			if strings.Contains(run.stdout, "resolved") {
				t.Errorf("script went on after the failure:\n%s", run.stdout)
			}
		})
	}
}

func TestInstallShMissingAssetReports404(t *testing.T) {
	// --version 9.9.9 has no assets: the stub answers 404 for every unrouted URL.
	run := runInstallSh(t, nil, map[string]string{"VERSION": "9.9.9"},
		`os=linux; arch=amd64; SUDO=""; resolve_release; install_binary nurproxy; echo installed`)
	if run.err == nil {
		t.Fatalf("install succeeded:\n%s", run.stdout)
	}
	want := "https://github.com/o/r/releases/download/v9.9.9/nurproxy_9.9.9_linux_amd64.tar.gz answered HTTP 404 (not found"
	if !strings.Contains(run.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, run.stderr)
	}
	if !strings.Contains(run.stderr, "HTTPS_PROXY") {
		t.Errorf("stderr lacks the proxy hint:\n%s", run.stderr)
	}
}

func TestInstallShLatestFollowsRenamedRepo(t *testing.T) {
	// A renamed repository answers its old /releases/latest with a redirect to
	// the new name's /releases/latest, which then points at the tag.
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 301, redirect: "https://github.com/n/r/releases/latest"},
		{url: "https://github.com/n/r/releases/latest", code: 302, redirect: "https://github.com/n/r/releases/tag/v2.0.0"},
	}, nil, `resolve_release; echo "TAG=$TAG"`)
	if run.err != nil {
		t.Fatalf("resolve failed: %v\n%s%s", run.err, run.stdout, run.stderr)
	}
	if !strings.Contains(run.stdout, "TAG=v2.0.0") {
		t.Errorf("stdout lacks TAG=v2.0.0:\n%s", run.stdout)
	}
	noGitHubAPI(t, run.urls)
}

func TestInstallShLatestRedirectLoopFails(t *testing.T) {
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 301, redirect: "https://github.com/o/r/releases/latest"},
	}, nil, `resolve_release; echo "TAG=$TAG"`)
	if run.err == nil {
		t.Fatalf("resolve succeeded on a redirect loop:\n%s", run.stdout)
	}
	if !strings.Contains(run.stderr, "could not determine the latest release of o/r") {
		t.Errorf("stderr lacks the reason:\n%s", run.stderr)
	}
	if len(run.urls) > 6 {
		t.Errorf("followed %d redirects, want a bounded number", len(run.urls))
	}
}

func TestInstallShMissingChecksumsExplained(t *testing.T) {
	sha := "sha256sum"
	if _, err := exec.LookPath(sha); err != nil {
		sha = "shasum -a 256"
	}
	const asset = "nurproxy_1.2.3_linux_amd64.tar.gz"
	archive, _ := releaseFixture(t, "nurproxy", asset)
	base := "https://github.com/o/r/releases/download/v1.2.3/"
	run := runInstallSh(t, []curlRoute{
		{url: base + asset, code: 200, body: archive},
	}, map[string]string{"VERSION": "1.2.3", "INSTALL_DIR": t.TempDir(), "SHA256": sha},
		`os=linux; arch=amd64; SUDO=""; resolve_release; install_binary nurproxy; echo installed`)
	if run.err == nil {
		t.Fatalf("install succeeded without checksums.txt:\n%s", run.stdout)
	}
	want := base + "checksums.txt answered HTTP 404 (release v1.2.3 publishes no checksums.txt"
	if !strings.Contains(run.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, run.stderr)
	}
	if strings.Contains(run.stderr, "wrong --version") {
		t.Errorf("stderr blames --version for a missing checksums.txt:\n%s", run.stderr)
	}
}

// The proxy URL may hold a password, so curl gets it in the environment and
// never as an argument.
func TestInstallShFetchUsesProxy(t *testing.T) {
	const proxy = "http://user:hidden@proxy.example.test:3128"
	run := runInstallSh(t, []curlRoute{
		{url: "https://github.com/o/r/releases/latest", code: 302, redirect: "https://github.com/o/r/releases/tag/v1.2.3"},
	}, map[string]string{"PROXY": proxy}, `resolve_release; echo "TAG=$TAG"`)
	if run.err != nil {
		t.Fatalf("resolve failed: %v\n%s%s", run.err, run.stdout, run.stderr)
	}
	if len(run.proxies) != len(run.urls) || len(run.urls) == 0 {
		t.Fatalf("curl calls %v used proxies %v, want the proxy on every call", run.urls, run.proxies)
	}
	for _, p := range run.proxies {
		if p != proxy {
			t.Errorf("curl proxy = %q, want %q", p, proxy)
		}
	}
	if run.args == "" || strings.Contains(run.args, "proxy.example.test") {
		t.Errorf("curl arguments missing or naming the proxy:\n%s", run.args)
	}
}

func TestInstallShFetchFailureNamesProxyFlag(t *testing.T) {
	run := runInstallSh(t, []curlRoute{{url: "https://github.com/o/r/releases/latest", exit: 7}},
		map[string]string{"PROXY": "http://proxy.example.test:3128"}, `resolve_release`)
	if run.err == nil {
		t.Fatal("resolve succeeded")
	}
	if !strings.Contains(run.stderr, "hint: --proxy is set") {
		t.Errorf("stderr lacks the --proxy hint:\n%s", run.stderr)
	}
}

// TestInstallShProxyReachesServiceInstall runs the whole script for the agent
// with curl, sudo and uname stubbed, and checks that --proxy is used for the
// downloads and handed on to "nurproxy-agent install" on stdin, so a password
// in it is in no argument list.
func TestInstallShProxyReachesServiceInstall(t *testing.T) {
	for _, viaEnv := range []bool{false, true} {
		t.Run(fmt.Sprintf("viaEnv=%t", viaEnv), func(t *testing.T) { testProxyReachesServiceInstall(t, viaEnv) })
	}
}

func testProxyReachesServiceInstall(t *testing.T, viaEnv bool) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar on PATH")
	}
	_, errSum := exec.LookPath("sha256sum")
	_, errShasum := exec.LookPath("shasum")
	if errSum != nil && errShasum != nil {
		t.Skip("no sha256sum or shasum on PATH")
	}
	const (
		proxy = "http://user:hidden@proxy.example.test:3128"
		asset = "nurproxy-agent_1.2.3_linux_amd64.tar.gz"
		base  = "https://github.com/o/r/releases/download/v1.2.3/"
	)
	archive, sums := releaseFixtureWith(t, "nurproxy-agent", asset, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_LOG\"\ncat > \"$ARGS_LOG.stdin\"\n")

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	installDir := filepath.Join(dir, "install")
	for _, d := range []string{binDir, installDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stubs := map[string]string{
		"curl":  curlStub,
		"sudo":  "#!/bin/sh\nexec \"$@\"\n",
		"uname": "#!/bin/sh\ncase \"$1\" in -m) echo x86_64 ;; *) echo Linux ;; esac\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	routes := fmt.Sprintf("%s 0 200 - %s\n%s 0 200 - %s\n", base+asset, archive, base+"checksums.txt", sums)
	routesFile := filepath.Join(dir, "routes")
	if err := os.WriteFile(routesFile, []byte(routes), 0o644); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "log")
	argsLog := filepath.Join(dir, "args")

	args := []string{filepath.Join("..", "..", "..", "scripts", "install.sh"),
		"agent", "--version", "1.2.3", "--repo", "o/r", "--bin-dir", installDir,
		"--orchestrator", "https://np.example.test", "--fqdn", "edge1.example.test"}
	if !viaEnv {
		args = append(args, "--proxy", proxy)
	}
	cmd := exec.Command(sh, args...)
	cmd.Env = []string{
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"TMPDIR=" + t.TempDir(),
		"STUB_ROUTES=" + routesFile,
		"STUB_LOG=" + logFile,
		"ARGS_LOG=" + argsLog,
	}
	if viaEnv {
		cmd.Env = append(cmd.Env, "NP_PROXY="+proxy)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh failed: %v\n%s", err, out)
	}
	proxies, err := os.ReadFile(logFile + ".proxy")
	if err != nil {
		t.Fatalf("no curl call used the proxy: %v\n%s", err, out)
	}
	urls, _ := os.ReadFile(logFile)
	if got, want := len(strings.Fields(string(proxies))), len(strings.Fields(string(urls))); got != want || want == 0 {
		t.Errorf("%d of %d curl calls used the proxy", got, want)
	}
	gotArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("service install did not run: %v\n%s", err, out)
	}
	want := "install\n--orchestrator\nhttps://np.example.test\n--fqdn\nedge1.example.test\n--proxy\n-\n"
	if string(gotArgs) != want {
		t.Errorf("service install args = %q, want %q", gotArgs, want)
	}
	if stdin, _ := os.ReadFile(argsLog + ".stdin"); string(stdin) != proxy+"\n" {
		t.Errorf("service install stdin = %q, want the proxy URL", stdin)
	}
	if curlArgs, _ := os.ReadFile(logFile + ".args"); len(curlArgs) == 0 || strings.Contains(string(curlArgs), "hidden") {
		t.Errorf("curl arguments missing or holding the password:\n%s", curlArgs)
	}
}

// TestInstallShNextStepsCarryProxy checks the closing hint: the commands it
// suggests for registering services carry --proxy when the script got one, and
// a proxy URL with credentials is not echoed back.
func TestInstallShNextStepsCarryProxy(t *testing.T) {
	defs := scriptFunctions(t, filepath.Join("..", "..", "..", "scripts", "install.sh"), "print_next_steps")
	tests := []struct {
		name, component, noService, proxy string
		want, notWant                     []string
	}{
		{
			name: "both without proxy", component: "both", noService: "1",
			want:    []string{"/opt/bin/nurproxy install --port 8080\n", "--fqdn <host.zone>\n"},
			notWant: []string{"--proxy"},
		},
		{
			name: "both with proxy", component: "both", noService: "1", proxy: "http://proxy.example.test:3128",
			want: []string{
				"/opt/bin/nurproxy install --port 8080 --proxy http://proxy.example.test:3128\n",
				"/opt/bin/nurproxy-agent install --orchestrator <URL> --fqdn <host.zone> --proxy http://proxy.example.test:3128\n",
			},
		},
		{
			name: "credentials are not echoed", component: "both", noService: "1", proxy: "http://user:secret@proxy.example.test:3128",
			want:    []string{"--port 8080 --proxy <proxy URL>\n"},
			notWant: []string{"secret"},
		},
		{
			name: "agent --no-service with proxy", component: "agent", noService: "1", proxy: "http://proxy.example.test:3128",
			want:    []string{"--no-service", "/opt/bin/nurproxy-agent install --orchestrator <URL> --fqdn <host.zone> --proxy http://proxy.example.test:3128\n"},
			notWant: []string{"nurproxy install"},
		},
		{
			name: "orchestrator --no-service with proxy", component: "orchestrator", noService: "1", proxy: "http://proxy.example.test:3128",
			want: []string{"/opt/bin/nurproxy install --port 8080 --proxy http://proxy.example.test:3128\n"},
		},
		{
			name: "registered service prints nothing", component: "agent", noService: "0", proxy: "http://proxy.example.test:3128",
			notWant: []string{"install"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := fmt.Sprintf("INSTALL_DIR=/opt/bin COMPONENT=%s NO_SERVICE=%s PROXY='%s'\n", tt.component, tt.noService, tt.proxy) +
				defs + "print_next_steps\n"
			out := runShell(t, script)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("hint lacks %q:\n%s", w, out)
				}
			}
			for _, nw := range tt.notWant {
				if strings.Contains(out, nw) {
					t.Errorf("hint contains %q:\n%s", nw, out)
				}
			}
		})
	}
}
