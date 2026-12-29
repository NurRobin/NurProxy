package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/ddns"
)

// publicIPFile is NP_DRY_RUN_PUBLIC_IP_FILE for a dry-run agent: the agent's
// public addresses come from this file instead of the lookup services, so the
// sandbox needs no network and a test can change the address. The file is read
// on every lookup. Lines:
//
//	v4=203.0.113.10
//	v6=2001:db8::10
//	none
//
// A missing family means the host has no address of it (the lookup returns
// ddns.ErrNoAddress); "none" (or an empty file) means no address at all. A
// file that cannot be read or parsed is a failed lookup. Blank lines and
// lines starting with # are skipped.
type publicIPFile struct {
	path string
}

// dryRunPublicIPFile returns the file source when the agent runs dry and the
// variable is set, nil otherwise.
func dryRunPublicIPFile(dryRun bool) *publicIPFile {
	if !dryRun {
		return nil
	}
	path := strings.TrimSpace(os.Getenv("NP_DRY_RUN_PUBLIC_IP_FILE"))
	if path == "" {
		return nil
	}
	return &publicIPFile{path: path}
}

// parsePublicIPFile reads the v4 and v6 address out of data.
func parsePublicIPFile(data []byte) (v4, v6 string, err error) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "none" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return "", "", fmt.Errorf("line %q is not v4=… or v6=…", line)
		}
		addr, perr := netip.ParseAddr(strings.TrimSpace(value))
		switch {
		case perr != nil:
			return "", "", fmt.Errorf("line %q: %w", line, perr)
		case key == "v4" && addr.Is4():
			v4 = addr.String()
		case key == "v6" && addr.Is6() && !addr.Is4In6():
			v6 = addr.String()
		default:
			return "", "", fmt.Errorf("line %q: not a %s address", line, key)
		}
	}
	return v4, v6, nil
}

func (f *publicIPFile) read() (v4, v6 string, err error) {
	data, err := os.ReadFile(f.path)
	if err != nil {
		return "", "", err
	}
	return parsePublicIPFile(data)
}

// lookup4 and lookup6 stand in for ddns.DetectPublicIP and DetectPublicIP6.
func (f *publicIPFile) lookup4(context.Context) (string, error) {
	v4, _, err := f.read()
	if err == nil && v4 == "" {
		err = fmt.Errorf("%w: dry-run: no IPv4 in %s", ddns.ErrNoAddress, f.path)
	}
	return v4, err
}

func (f *publicIPFile) lookup6(context.Context) (string, error) {
	_, v6, err := f.read()
	if err == nil && v6 == "" {
		err = fmt.Errorf("%w: dry-run: no IPv6 in %s", ddns.ErrNoAddress, f.path)
	}
	return v6, err
}

// watch calls onChange whenever the file's content changes, checking every
// interval until ctx ends. A real address change usually drops the agent's
// connections, and the reconnect makes the agent look its address up again;
// on loopback nothing drops, so the file change stands in for that.
func (f *publicIPFile) watch(ctx context.Context, every time.Duration, onChange func()) {
	last, _ := os.ReadFile(f.path)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cur, _ := os.ReadFile(f.path)
			if !bytes.Equal(cur, last) {
				last = cur
				onChange()
			}
		}
	}
}
