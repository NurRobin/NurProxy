//go:build unix

package dataperms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// asRoot makes the test's own user count as root for OpenServiceDir.
func asRoot(t *testing.T) {
	t.Helper()
	old := rootUID
	rootUID = uint32(os.Getuid())
	t.Cleanup(func() { rootUID = old })
}

func TestOpenServiceDirCreatesTraversableParents(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)
	base := t.TempDir()
	path := filepath.Join(base, "agent", "state")
	dir, info, err := OpenServiceDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if !info.Created || info.UID != os.Getuid() {
		t.Errorf("info = %+v, want a new directory of uid %d", info, os.Getuid())
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o755 {
		t.Errorf("parent mode = %04o, want 0755 so the service user gets through", got)
	}
	again, info, err := OpenServiceDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if info.Created {
		t.Error("an existing directory was reported as created")
	}
}

func TestOpenServiceDirLinks(t *testing.T) {
	tests := []struct {
		name string
		root bool        // the links belong to root
		mode os.FileMode // of the directory holding the link
		want string      // "" = refused
	}{
		{"planted by another user", false, 0o755, ""},
		{"root's link in a directory others can write", true, 0o777, ""},
		{"root's link in root's directory", true, 0o755, "target/data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.root {
				asRoot(t)
			} else if os.Getuid() == 0 {
				t.Skip("runs as root")
			}
			base := t.TempDir()
			target := filepath.Join(base, "target", "data")
			holder := filepath.Join(base, "holder")
			for _, d := range []string{target, holder} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(holder, tt.mode); err != nil {
				t.Fatal(err)
			}
			// Relative, so ".." in a target is covered as well.
			if err := os.Symlink("../target", filepath.Join(holder, "link")); err != nil {
				t.Fatal(err)
			}
			dir, _, err := OpenServiceDir(filepath.Join(holder, "link", "data"), true)
			if tt.want == "" {
				if err == nil || !strings.Contains(err.Error(), "symlink") {
					t.Fatalf("err = %v, want a refused symlink", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			if err := dir.ReplaceFile("probe", []byte("x"), 0o600, -1, -1); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(base, tt.want, "probe")); err != nil {
				t.Errorf("link not followed: %v", err)
			}
		})
	}
}

func TestReplaceFileNeverWritesThroughALink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.WriteFile(outside, []byte("root's"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(data, "agent.yaml")); err != nil {
		t.Fatal(err)
	}
	dir, _, err := OpenServiceDir(data, false)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dir.ReplaceFile("agent.yaml", []byte("new"), 0o640, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(outside); string(got) != "root's" {
		t.Errorf("link target was changed to %q", got)
	}
	fi, err := os.Lstat(filepath.Join(data, "agent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("agent.yaml mode = %v, want a regular file with 0640", fi.Mode())
	}
	entries, err := os.ReadDir(data)
	if err != nil || len(entries) != 1 {
		t.Errorf("entries = %v (%v), want only agent.yaml", entries, err)
	}
}

// A directory somebody else creates at the same moment is not ours: its mode
// stays and it does not count as created.
func TestOpenServiceDirLeavesALostRaceAlone(t *testing.T) {
	mkdirat = func(fd int, name string, _ uint32) error {
		if err := unix.Mkdirat(fd, name, 0o700); err != nil {
			return err
		}
		return unix.EEXIST
	}
	t.Cleanup(func() { mkdirat = unix.Mkdirat })
	path := filepath.Join(t.TempDir(), "state")
	dir, info, err := OpenServiceDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	fi, err := dir.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Created || fi.Mode().Perm() != 0o700 {
		t.Errorf("created = %v, mode = %v, want an untouched directory", info.Created, fi.Mode())
	}
}

func TestOpenServiceDirReportsWritableDirectory(t *testing.T) {
	for mode, want := range map[os.FileMode]bool{0o755: false, 0o775: true, 0o757: true, 0o777 | os.ModeSticky: true} {
		path := t.TempDir()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		dir, info, err := OpenServiceDir(path, false)
		if err != nil {
			t.Fatal(err)
		}
		_ = dir.Close()
		if info.OthersWrite != want {
			t.Errorf("mode %v: OthersWrite = %v, want %v", mode, info.OthersWrite, want)
		}
	}
}
