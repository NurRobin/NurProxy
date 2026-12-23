package install

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvironmentDataDirSupportsSystemdQuotingAndEscapes(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"NP_DATA_DIR=/srv/nurproxy\n", "/srv/nurproxy"},
		{"NP_DATA_DIR=\"/srv/nurproxy\"\n", "/srv/nurproxy"},
		{"NP_DATA_DIR='/srv/nurproxy'\n", "/srv/nurproxy"},
		{"NP_DATA_DIR=\\/srv\\/nurproxy\n", "/srv/nurproxy"},
		{"# comment\nNP_PORT=8080\n NP_DATA_DIR = \"/srv/nurproxy\" \n", "/srv/nurproxy"},
	} {
		got, found, err := ParseEnvironmentDataDir(strings.NewReader(tt.input))
		if err != nil || !found || got != tt.want {
			t.Errorf("parse %q = %q,%v,%v want %q,true,nil", tt.input, got, found, err, tt.want)
		}
	}
}

func TestParseEnvironmentDataDirFailsClosed(t *testing.T) {
	for _, input := range []string{
		"NP_DATA_DIR=/srv/one\nNP_DATA_DIR=/srv/two\n",
		"NP_DATA_DIR=\"/srv/unterminated\n",
		"NP_DATA_DIR=/srv/trailing\\\n",
		"NP_DATA_DIR=/srv/control\x00name\n",
		"NP_DATA_DIR='one' trailing\n",
		"NP_DATA_DIR\n",
	} {
		if _, _, err := ParseEnvironmentDataDir(strings.NewReader(input)); err == nil {
			t.Errorf("accepted malformed input %q", input)
		}
	}
}

func TestRenderDataDirDropInPinsExactWritablePath(t *testing.T) {
	got, err := RenderDataDirDropIn("/srv/nurproxy")
	if err != nil {
		t.Fatal(err)
	}
	want := "[Service]\nReadWritePaths=\nReadWritePaths=/srv/nurproxy\n"
	if got != want {
		t.Fatalf("drop-in = %q, want %q", got, want)
	}
}

func TestRenderDataDirDropInRejectsUnsafeOrSandboxInaccessiblePaths(t *testing.T) {
	for _, path := range []string{"relative/data", "/", "/srv/../etc", "/srv/bad path", "/home/main/data", "/root/data", "/tmp/data", "/var/tmp/data", "/proc/data", "/sys/data", "/dev/data", "/run/user/1000/data"} {
		t.Run(path, func(t *testing.T) {
			if _, err := RenderDataDirDropIn(path); err == nil {
				t.Fatalf("accepted unsafe data dir %q", path)
			}
		})
	}
}

func TestWriteDataDirDropInAtomicallyReplacesLinkedDestination(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "data-dir.conf")
	if err := os.Symlink(outside, dest); err != nil {
		t.Fatal(err)
	}
	if err := WriteDataDirDropIn(dest, "/srv/nurproxy"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(outside); string(got) != "unchanged" {
		t.Fatalf("outside changed: %q", got)
	}
	info, err := os.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
		t.Fatalf("drop-in mode/type = %v", info.Mode())
	}
}

func TestRenderUnitHardening(t *testing.T) {
	s := Service{
		Name:         "nurproxy-agent",
		Description:  "NurProxy agent",
		BinaryPath:   "/usr/local/bin/nurproxy-agent",
		Args:         []string{"--data-dir", "/var/lib/nurproxy-agent"},
		User:         "root",
		DataDir:      "/var/lib/nurproxy-agent",
		Capabilities: []string{"CAP_NET_BIND_SERVICE"},
	}
	unit := RenderUnit(s)

	must := []string{
		"Description=NurProxy agent",
		"After=network-online.target",
		"ExecStart=/usr/local/bin/nurproxy-agent --data-dir /var/lib/nurproxy-agent",
		"Restart=on-failure",
		"UMask=0077",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"ReadWritePaths=/var/lib/nurproxy-agent",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"WantedBy=multi-user.target",
	}
	for _, m := range must {
		if !strings.Contains(unit, m) {
			t.Errorf("unit missing %q\n---\n%s", m, unit)
		}
	}
}

func TestRenderUnitWritePaths(t *testing.T) {
	s := Service{
		Name:       "nurproxy-agent",
		BinaryPath: "/usr/local/bin/nurproxy-agent",
		DataDir:    "/var/lib/nurproxy-agent",
		WritePaths: []string{"-/etc/nginx", "-/var/log/nginx"},
	}
	unit := RenderUnit(s)
	// DataDir keeps its own line; the extra proxy trees join one further line so
	// ProtectSystem=strict no longer makes /etc/nginx a read-only mount.
	for _, m := range []string{
		"ReadWritePaths=/var/lib/nurproxy-agent\n",
		"ReadWritePaths=-/etc/nginx -/var/log/nginx\n",
	} {
		if !strings.Contains(unit, m) {
			t.Errorf("unit missing %q\n---\n%s", m, unit)
		}
	}
}

func TestRenderUnitOptionalsOmitted(t *testing.T) {
	// No caps, no env file, no data dir → those lines must be absent.
	s := Service{Name: "nurproxy", Description: "NurProxy", BinaryPath: "/usr/local/bin/nurproxy", User: "root"}
	unit := RenderUnit(s)
	for _, absent := range []string{"AmbientCapabilities", "EnvironmentFile", "ReadWritePaths"} {
		if strings.Contains(unit, absent) {
			t.Errorf("unit should not contain %q when unset\n%s", absent, unit)
		}
	}
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/nurproxy\n") {
		t.Errorf("ExecStart should have no args\n%s", unit)
	}
}

func TestRenderUnitWithEnvFile(t *testing.T) {
	s := Service{Name: "nurproxy", BinaryPath: "/usr/local/bin/nurproxy", EnvFile: "/etc/nurproxy/nurproxy.env"}
	if !strings.Contains(RenderUnit(s), "EnvironmentFile=/etc/nurproxy/nurproxy.env") {
		t.Error("expected EnvironmentFile line")
	}
}

func TestRenderEnvSortedAndFormatted(t *testing.T) {
	got := RenderEnv(map[string]string{"NP_PORT": "8080", "NP_DATA_DIR": "/var/lib/nurproxy"})
	want := "NP_DATA_DIR=/var/lib/nurproxy\nNP_PORT=8080\n"
	if got != want {
		t.Errorf("RenderEnv = %q, want %q", got, want)
	}
}

func TestUnitPath(t *testing.T) {
	if p := (Service{Name: "nurproxy"}).UnitPath(); p != "/etc/systemd/system/nurproxy.service" {
		t.Errorf("UnitPath = %q", p)
	}
}

func TestReadProxyFlag(t *testing.T) {
	const secret = "http://user:hidden@proxy.example.com:3128"
	in := strings.NewReader(secret + "\nnext answer\n")
	if got, err := ReadProxyFlag("-", in); err != nil || got != secret {
		t.Fatalf("from stdin = %q, %v", got, err)
	}
	if rest, _ := io.ReadAll(in); string(rest) != "next answer\n" {
		t.Errorf("rest of stdin = %q, want it left for prompts", rest)
	}
	if got, err := ReadProxyFlag("-", strings.NewReader(secret)); err != nil || got != secret {
		t.Errorf("without newline = %q, %v", got, err)
	}
	if got, err := ReadProxyFlag("", in); err != nil || got != "" {
		t.Errorf("no flag = %q, %v", got, err)
	}
	if got, err := ReadProxyFlag(secret, in); err != nil || got != secret {
		t.Errorf("plain value = %q, %v", got, err)
	}
	for _, bad := range []string{"", "\n", strings.Repeat("a", 5000)} {
		if _, err := ReadProxyFlag("-", strings.NewReader(bad)); err == nil {
			t.Errorf("stdin of %d bytes accepted, want an error", len(bad))
		}
	}
}

func TestProxyEnv(t *testing.T) {
	got, err := ProxyEnv("  http://user:p%40ss@proxy.example.com:3128 ")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"HTTPS_PROXY": "http://user:p%40ss@proxy.example.com:3128",
		"HTTP_PROXY":  "http://user:p%40ss@proxy.example.com:3128",
		"NO_PROXY":    "localhost,127.0.0.1,::1",
	}
	if len(got) != len(want) {
		t.Fatalf("ProxyEnv = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, ok := range []string{"https://proxy.example.com", "socks5://10.0.0.1:1080", "socks5h://proxy:1080"} {
		if _, err := ProxyEnv(ok); err != nil {
			t.Errorf("ProxyEnv(%q) rejected: %v", ok, err)
		}
	}
	if env, err := ProxyEnv(""); env != nil || err != nil {
		t.Errorf("ProxyEnv(\"\") = %v, %v; want nil, nil", env, err)
	}
}

func TestProxyEnvRejectsUnsafeOrMalformed(t *testing.T) {
	for _, raw := range []string{
		"proxy.example.com:3128",            // no scheme
		"ftp://proxy.example.com",           // wrong scheme
		"http://",                           // no host
		"http://proxy.example.com\nX=1",     // would inject a second env line
		"http://proxy example.com",          // whitespace
		"http://u:pa$$@proxy.example.com",   // $ is expanded by OpenRC's export
		"http://u:\"x@proxy.example.com",    // quote breaks env-file quoting
		"http://u:pa`id`@proxy.example.com", // command substitution
		"http://[::1",                       // unparsable
	} {
		if _, err := ProxyEnv(raw); err == nil {
			t.Errorf("ProxyEnv(%q) accepted", raw)
		}
	}
}

func TestProxyEnvErrorHidesPassword(t *testing.T) {
	_, err := ProxyEnv("http://user:secretpw@[::1")
	if err == nil {
		t.Fatal("accepted unparsable URL")
	}
	if strings.Contains(err.Error(), "secretpw") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestRenderEnvWithProxy(t *testing.T) {
	env, err := ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	env["NP_PORT"] = "8080"
	got := RenderEnv(env)
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\nNP_PORT=8080\n"
	if got != want {
		t.Errorf("RenderEnv = %q, want %q", got, want)
	}
}

// TestCheckEnvExposure guards that a credentialed --proxy is only accepted
// where it lands in a root-only file: systemd's 0640 EnvironmentFile. OpenRC,
// rc.d and launchd write the environment into world-readable files.
func TestCheckEnvExposure(t *testing.T) {
	withCreds, err := ProxyEnv("http://user:pw@proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		manager string
		env     map[string]string
		wantErr bool
	}{
		{"systemd", withCreds, false},
		{"none", withCreds, false},
		{"openrc", withCreds, true},
		{"rc.d", withCreds, true},
		{"launchd", withCreds, true},
		{"openrc", plain, false},
		{"rc.d", plain, false},
		{"launchd", plain, false},
		{"openrc", map[string]string{"NP_PORT": "8080"}, false},
	} {
		err := checkEnvExposure(tc.manager, Service{Name: "x", Env: tc.env})
		if (err != nil) != tc.wantErr {
			t.Errorf("checkEnvExposure(%s, %v) = %v, wantErr %v", tc.manager, tc.env, err, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "pw") {
			t.Errorf("error leaks the password: %v", err)
		}
	}
}
