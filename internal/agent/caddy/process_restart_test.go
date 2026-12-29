package caddy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// A restart (Stop, then Start at once) leaves the new process reported as
// running: the old one's exit must not clear the state of its successor, and
// Stop returns only after the old process is gone, so its ports are free.
func TestProcess_StopThenStart_newProcessStaysRunning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in for caddy")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "caddy"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Something listens on the admin port, so Start does not wait out its
	// admin-ready timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	p := NewProcess(ln.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	old := p.cmd.Process.Pid

	if err := p.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := syscall.Kill(old, 0); err == nil {
		t.Errorf("old process %d still exists when Stop returned", old)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if p.cmd.Process.Pid == old {
		t.Fatal("second Start reused the old process")
	}
	time.Sleep(300 * time.Millisecond)
	if !p.Running() {
		t.Fatal("the restarted process is reported as stopped")
	}

	// The process exiting on its own is still noticed.
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.Running() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if p.Running() {
		t.Fatal("an exited process is still reported as running")
	}
	// Stop on a process that is already gone is not an error.
	if err := p.Stop(); err != nil {
		t.Fatalf("Stop after exit: %v", err)
	}
}
