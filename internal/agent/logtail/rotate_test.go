package logtail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRotatingFile_rotatesBySize(t *testing.T) {
	tests := []struct {
		name        string
		maxBytes    int64
		backups     int
		writes      []string
		wantCurrent string
		wantFiles   map[string]string // suffix → content; "" suffix is the live file
		wantMissing []string
	}{
		{
			name:        "under the limit stays in one file",
			maxBytes:    100,
			backups:     2,
			writes:      []string{"a\n", "b\n"},
			wantCurrent: "a\nb\n",
		},
		{
			name:        "write past the limit rotates first",
			maxBytes:    4,
			backups:     2,
			writes:      []string{"aa\n", "bb\n"},
			wantCurrent: "bb\n",
			wantFiles:   map[string]string{".1": "aa\n"},
		},
		{
			name:        "oldest generation is dropped",
			maxBytes:    3,
			backups:     2,
			writes:      []string{"11\n", "22\n", "33\n", "44\n"},
			wantCurrent: "44\n",
			wantFiles:   map[string]string{".1": "33\n", ".2": "22\n"},
			wantMissing: []string{".3"},
		},
		{
			name:        "oversized single write lands whole",
			maxBytes:    2,
			backups:     1,
			writes:      []string{"x\n", "longer line\n"},
			wantCurrent: "longer line\n",
			wantFiles:   map[string]string{".1": "x\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "logs", "a.log")
			r, err := OpenRotating(path, tt.maxBytes, tt.backups)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.writes {
				if _, err := r.Write([]byte(w)); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, path); got != tt.wantCurrent {
				t.Errorf("live file = %q, want %q", got, tt.wantCurrent)
			}
			for suffix, want := range tt.wantFiles {
				if got := readFile(t, path+suffix); got != want {
					t.Errorf("%s = %q, want %q", suffix, got, want)
				}
			}
			for _, suffix := range tt.wantMissing {
				if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
					t.Errorf("%s should not exist (err=%v)", suffix, err)
				}
			}
		})
	}
}

func TestRotatingFile_appendsToExistingAndRefusesAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	r, err := OpenRotating(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if got := readFile(t, path); got != "old\nnew\n" {
		t.Errorf("got %q", got)
	}
	if _, err := r.Write([]byte("late\n")); err == nil {
		t.Error("write after Close should fail")
	}
}

func TestOwnLogPaths(t *testing.T) {
	tests := []struct {
		name    string
		dataDir string
		wantErr bool
	}{
		{name: "absolute data dir", dataDir: "/var/lib/nurproxy-agent"},
		{name: "relative data dir becomes absolute", dataDir: "data"},
		{name: "empty data dir", dataDir: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, p, err := OwnLogPaths(tt.dataDir)
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !filepath.IsAbs(a) || !filepath.IsAbs(p) {
				t.Errorf("paths not absolute: %q %q", a, p)
			}
			if filepath.Base(a) != AgentLogName || filepath.Base(p) != ProxyLogName {
				t.Errorf("names: %q %q", a, p)
			}
			if filepath.Base(filepath.Dir(a)) != "logs" {
				t.Errorf("dir: %q", a)
			}
			// Both must pass the allowlist when listed exactly.
			if !PathAllowed(a, []string{a, p}) || !PathAllowed(p, []string{a, p}) {
				t.Error("own log paths should be allowed when listed")
			}
		})
	}
}

// A tail keeps following after its file is rotated away by RotatingFile.
func TestTailer_followsAcrossRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	r, err := OpenRotating(path, 16, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []string
	tailer, err := NewTailer(path, 10, []string{path}, func(c Chunk) {
		mu.Lock()
		got = append(got, c.Lines...)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tailer.Run(ctx); close(done) }()

	waitForLine(t, &mu, &got, "first")
	// 6 + 13 > 16 → this write rotates the file first.
	if _, err := r.Write([]byte("after-rotate\n")); err != nil {
		t.Fatal(err)
	}
	waitForLine(t, &mu, &got, "after-rotate")
	cancel()
	<-done
}

func waitForLine(t *testing.T, mu *sync.Mutex, got *[]string, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		joined := strings.Join(*got, "|")
		mu.Unlock()
		if strings.Contains(joined, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("never saw %q, got %v", want, *got)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
