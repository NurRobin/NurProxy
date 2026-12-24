package install

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func currentUser(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestSystemUserCommands(t *testing.T) {
	tests := []struct {
		name, goos  string
		tools       []string
		groupExists bool
		want        []string // nil = refused
	}{
		{"debian", "linux", []string{"useradd", "groupadd", "adduser", "addgroup"}, false, []string{
			"groupadd --system nurproxy",
			"useradd --system --gid nurproxy --home-dir /d --no-create-home --shell /usr/sbin/nologin nurproxy"}},
		{"alpine", "linux", []string{"adduser", "addgroup"}, false, []string{
			"addgroup -S nurproxy",
			"adduser -S -D -H -h /d -s /sbin/nologin -G nurproxy nurproxy"}},
		{"group already there", "linux", []string{"useradd", "groupadd"}, true, []string{
			"useradd --system --gid nurproxy --home-dir /d --no-create-home --shell /usr/sbin/nologin nurproxy"}},
		{"freebsd", "freebsd", []string{"pw", "adduser"}, false, []string{
			"pw groupadd nurproxy",
			"pw useradd nurproxy -g nurproxy -d /d -s /usr/sbin/nologin -c NurProxy service"}},
		{"macos", "darwin", nil, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			commands, err := systemUserCommands(tt.goos, func(tool string) bool { return slices.Contains(tt.tools, tool) }, "nurproxy", "/d", tt.groupExists)
			if tt.want == nil {
				if err == nil || !strings.Contains(err.Error(), "--user") {
					t.Fatalf("err = %v, want one that names --user", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, c := range commands {
				got = append(got, strings.Join(c, " "))
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("commands:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

// The service user must get through to its data dir whatever root's umask is.
func TestEnsureDataDirParentLetsServiceUserThrough(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := filepath.Join(t.TempDir(), "nurproxy-agent")
	s := Service{User: currentUser(t), DataDir: filepath.Join(root, "state"), RootDir: root}
	for _, existing := range []bool{false, true} {
		if existing {
			// What an earlier release's setup left behind.
			if err := os.Chmod(root, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := ensureDataDir(s, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got := perm(t, root); got != 0o755 {
			t.Errorf("existing=%v: %s has mode %04o, want 0755", existing, root, got)
		}
		if got := perm(t, s.DataDir); got != 0o750 {
			t.Errorf("existing=%v: data dir has mode %04o, want 0750", existing, got)
		}
	}
}

// The agent owns its data dir and may have replaced agent.yaml with a link.
// Installing again as root must not write to its target or give it away.
func TestEnsureDataDirDoesNotFollowPlantedLinks(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the links must not belong to root")
	}
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o750); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(data, "agent.yaml")
	if err := os.Symlink(target, config); err != nil {
		t.Fatal(err)
	}
	s := Service{User: currentUser(t), DataDir: data, ConfigFile: config, ConfigData: "fqdn: edge1.example.com\n"}
	if err := ensureDataDir(s, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "root's" {
		t.Errorf("link target now holds %q", got)
	}
	if fi, err := os.Lstat(config); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("agent.yaml is not a regular file: %v %v", fi, err)
	}

	linked := filepath.Join(base, "linked")
	if err := os.Symlink(data, linked); err != nil {
		t.Fatal(err)
	}
	if err := ensureDataDir(Service{User: s.User, DataDir: linked}, io.Discard); err == nil {
		t.Error("a data dir that is a planted link was accepted")
	}
}

// The AUR package shipped agent.env with 0644, and the file can hold a proxy
// password.
func TestWriteEnvFileTightensExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteEnvFile(path, map[string]string{"HTTPS_PROXY": "http://u:p@proxy.example.com"}, "nurproxy", io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := perm(t, path); got != 0o640 {
		t.Errorf("mode = %04o, want 0640", got)
	}
}

func TestRemoveDataEntriesKeepsTheRest(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "nurproxy-agent")
	for _, dir := range []string{"state", "certs", "instances/work/state", "byhand"} {
		if err := os.MkdirAll(filepath.Join(data, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"state/token", "instances/work/state/token", "byhand/token"} {
		if err := os.WriteFile(filepath.Join(data, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := Service{Name: "nurproxy-agent", DataDir: data, DataEntries: []string{"state", "certs", "token"}}
	var out strings.Builder
	if err := removeData(s, true, &out); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"state", "certs"} {
		if _, err := os.Lstat(filepath.Join(data, gone)); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", gone, err)
		}
	}
	for _, kept := range []string{"instances/work/state/token", "byhand/token"} {
		if _, err := os.Lstat(filepath.Join(data, kept)); err != nil {
			t.Errorf("%s was removed: %v", kept, err)
		}
	}
	if !strings.Contains(out.String(), "byhand, instances") {
		t.Errorf("output does not name what stays:\n%s", out.String())
	}

	// With nothing else in it, the directory itself goes too.
	s.DataEntries = []string{"instances", "byhand"}
	if err := removeData(s, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(data); !os.IsNotExist(err) {
		t.Errorf("empty data dir is still there (%v)", err)
	}
}

// Nothing but sysusers.d and tmpfiles.d prepares a host for the AUR package,
// so they have to create what the packaged unit needs to start.
func TestAURPackageCreatesUserAndDirectories(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	read := func(parts ...string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(read("deploy", "packaging", "nurproxy-agent.sysusers"), "\nu nurproxy - ") {
		t.Error("sysusers entry does not create the user nurproxy")
	}
	dirs := read("deploy", "packaging", "nurproxy-agent-dirs.tmpfiles")
	for _, line := range strings.Split(read("deploy", "packaging", "nurproxy-agent.service"), "\n") {
		value, ok := strings.CutPrefix(line, "ReadWritePaths=")
		if !ok {
			continue
		}
		for _, path := range strings.Fields(value) {
			if !strings.HasPrefix(path, "-") && !strings.Contains(dirs, "\nd "+path+" ") {
				t.Errorf("the unit does not start without %s, and tmpfiles does not create it", path)
			}
		}
	}
	goreleaser := read(".goreleaser.yml")
	for _, want := range []string{
		"      - src: deploy/packaging/nurproxy-agent-dirs.tmpfiles\n        strip_parent: true\n",
		`install -Dm644 "./nurproxy-agent-dirs.tmpfiles" "${pkgdir}/usr/lib/tmpfiles.d/nurproxy-agent-dirs.conf"`,
		`install -Dm640 "./nurproxy-agent.env.example" "${pkgdir}/etc/nurproxy-agent/agent.env"`,
	} {
		if !strings.Contains(goreleaser, want) {
			t.Errorf(".goreleaser.yml lacks %q", want)
		}
	}
	// It would also move the data of an agent started with its own arguments.
	// apply looks in /data by itself.
	if strings.Contains(read("deploy", "Dockerfile.agent"), "NP_DATA_DIR") {
		t.Error("Dockerfile.agent sets NP_DATA_DIR")
	}
}

func TestUseSystemPath(t *testing.T) {
	for path, want := range map[string]string{
		"":                   "/usr/local/sbin:/usr/sbin:/sbin",
		"/usr/bin:/bin":      "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
		"/usr/sbin:/usr/bin": "/usr/sbin:/usr/bin:/usr/local/sbin:/sbin",
	} {
		t.Setenv("PATH", path)
		UseSystemPath()
		if got := os.Getenv("PATH"); got != want {
			t.Errorf("PATH %q became %q, want %q", path, got, want)
		}
	}
}
