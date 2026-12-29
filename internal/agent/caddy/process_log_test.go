package caddy

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes exec makes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The Caddy subprocess's stdout and stderr reach the configured log writer.
func TestProcess_WithLogOutput_capturesStdoutAndStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in for caddy")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\necho caddy-stdout-line\necho caddy-stderr-line >&2\n"
	if err := os.WriteFile(filepath.Join(dir, "caddy"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	var out syncBuffer
	// Port 1 never accepts, so Start waits out its admin-ready timeout (~5 s).
	p := NewProcess(1).WithLogOutput(&out)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if p.IsMock() {
		t.Fatal("stand-in caddy should not be treated as missing")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := out.String()
		if strings.Contains(s, "caddy-stdout-line") && strings.Contains(s, "caddy-stderr-line") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("log output = %q", out.String())
}
