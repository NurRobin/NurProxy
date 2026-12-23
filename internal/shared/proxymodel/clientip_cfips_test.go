//go:build cfips

// This test compares cloudflareNetworks with the ranges Cloudflare publishes.
// It needs the internet, so it only builds with -tags=cfips and runs in the
// integration workflow, never in the normal unit tests.

package proxymodel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var cloudflarePublishedLists = []string{
	"https://www.cloudflare.com/ips-v4/",
	"https://www.cloudflare.com/ips-v6/",
}

func TestCloudflareNetworksMatchPublished(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	published := map[netip.Prefix]bool{}
	for _, url := range cloudflarePublishedLists {
		prefixes, err := fetchPrefixList(ctx, url)
		if err != nil {
			t.Fatalf("fetching %s: %v", url, err)
		}
		if len(prefixes) == 0 {
			t.Fatalf("%s returned no prefixes", url)
		}
		for _, p := range prefixes {
			published[p] = true
		}
	}

	ours := map[netip.Prefix]bool{}
	for _, s := range cloudflareNetworks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatalf("cloudflareNetworks entry %q: %v", s, err)
		}
		ours[p.Masked()] = true
	}

	var missing, stale []string
	for p := range published {
		if !ours[p] {
			missing = append(missing, p.String())
		}
	}
	for p := range ours {
		if !published[p] {
			stale = append(stale, p.String())
		}
	}
	slices.Sort(missing)
	slices.Sort(stale)
	if len(missing) > 0 || len(stale) > 0 {
		t.Errorf("cloudflareNetworks in clientip.go is out of date with Cloudflare's published ranges\n"+
			"  published but missing: %v\n  listed but no longer published: %v\n"+
			"update the list and its \"checked\" date", missing, stale)
	}
}

// fetchPrefixList reads one of Cloudflare's plain-text range lists (one CIDR
// per line), retrying transient failures.
func fetchPrefixList(ctx context.Context, url string) ([]netip.Prefix, error) {
	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%w (last error: %v)", ctx.Err(), lastErr)
			case <-time.After(time.Duration(attempt) * 5 * time.Second):
			}
		}
		body, err := getText(ctx, url)
		if err != nil {
			lastErr = err
			continue
		}
		return parsePrefixList(body)
	}
	return nil, lastErr
}

func getText(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), err
}

func parsePrefixList(body string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, fmt.Errorf("line %q: %w", line, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, scanner.Err()
}
