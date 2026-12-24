package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Each beat reports the outcome of the address lookups as ip_state: ok, none
// (ErrNoAddress: the host has no address of the family) or error (anything
// else). The orchestrator forgets a stored address only on "none".
func TestHeartbeatReportsIPState(t *testing.T) {
	noAddr := fmt.Errorf("%w: test", ErrNoAddress)
	tests := []struct {
		name       string
		err4, err6 error
		want       models.PublicIPState
	}{
		{"dual stack", nil, nil, models.PublicIPState{V4: "ok", V6: "ok"}},
		{"IPv6 only host", noAddr, nil, models.PublicIPState{V4: "none", V6: "ok"}},
		{"IPv4 only host", nil, noAddr, models.PublicIPState{V4: "ok", V6: "none"}},
		{"lookup services down", errors.New("timeout"), errors.New("timeout"), models.PublicIPState{V4: "error", V6: "error"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got heartbeatPayload
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = heartbeatPayload{}
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
					t.Errorf("decode: %v", err)
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			h.lookupIP4 = func(context.Context) (string, error) {
				if tt.err4 != nil {
					return "", tt.err4
				}
				return "203.0.113.1", nil
			}
			h.lookupIP6 = func(context.Context) (string, error) {
				if tt.err6 != nil {
					return "", tt.err6
				}
				return "2001:db8::1", nil
			}
			h.sendHeartbeat(context.Background())
			tt.want.Checked = true
			if got.IPState == nil || *got.IPState != tt.want {
				t.Fatalf("ip_state = %+v, want %+v", got.IPState, tt.want)
			}
		})
	}
}

// A failed lookup only counts as "the host has no address" when no interface
// carries one of that family; private IPv4 counts (NAT), ULA and link-local
// IPv6 do not.
func TestAddrCounts(t *testing.T) {
	tests := []struct {
		addr   string
		family ipFamily
		want   bool
	}{
		{"192.168.1.10", wantIPv4, true},
		{"203.0.113.5", wantIPv4, true},
		{"127.0.0.1", wantIPv4, false},
		{"169.254.1.1", wantIPv4, false},
		{"2001:db8::1", wantIPv4, false},
		{"2001:db8::1", wantIPv6, true},
		{"fd00::1", wantIPv6, false},
		{"fe80::1", wantIPv6, false},
		{"::1", wantIPv6, false},
		{"192.168.1.10", wantIPv6, false},
	}
	for _, tt := range tests {
		if got := addrCounts(netip.MustParseAddr(tt.addr), tt.family); got != tt.want {
			t.Errorf("addrCounts(%s, %d) = %t, want %t", tt.addr, tt.family, got, tt.want)
		}
	}
}

func TestDetectPublicIPNoAddress(t *testing.T) {
	old := hostHasAddress
	t.Cleanup(func() { hostHasAddress = old })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // every service fails at once

	hostHasAddress = func(ipFamily) bool { return false }
	if _, err := DetectPublicIP6(ctx); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("no IPv6 on the host: err = %v, want ErrNoAddress", err)
	}
	if _, err := DetectPublicIP(ctx); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("no IPv4 on the host: err = %v, want ErrNoAddress", err)
	}
	hostHasAddress = func(ipFamily) bool { return true }
	if _, err := DetectPublicIP6(ctx); err == nil || errors.Is(err, ErrNoAddress) {
		t.Fatalf("host with IPv6: err = %v, want a plain failure", err)
	}
}

// TestIP6NoneIsCheckedAgain: a host whose IPv6 address appears a moment after
// the start, or later, is noticed on the next beat instead of 30 minutes later,
// while a host that never has one is looked up only a few times. A failed
// lookup on a host with an address is still remembered for 30 minutes.
func TestIP6NoneIsCheckedAgain(t *testing.T) {
	oldHas := hostHasAddress
	t.Cleanup(func() { hostHasAddress = oldHas })
	const beat = 30 * time.Second
	tests := []struct {
		name        string
		appearsAt   time.Duration // when the host gets its address
		fails       bool          // the lookup fails although there is one
		until       time.Duration
		wantState   string
		wantLookups int
	}{
		{"address 20 s after the start", 20 * time.Second, false, beat, models.IPStateOK, 2},
		{"address after 10 minutes", 10*time.Minute - time.Second, false, 10 * time.Minute, models.IPStateOK, ip6NoneLookups + 1},
		{"never", 24 * time.Hour, false, 29 * time.Minute, models.IPStateNone, ip6NoneLookups},
		{"address the services cannot see", 0, true, 29 * time.Minute, models.IPStateError, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			now, lookups := start, 0
			has := func() bool { return now.Sub(start) >= tt.appearsAt }
			hostHasAddress = func(ipFamily) bool { return has() }
			h := New("http://unused", "agent-1", "token", "v1", time.Hour, nil)
			h.now = func() time.Time { return now }
			h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
			h.lookupIP6 = func(context.Context) (string, error) {
				lookups++
				switch {
				case !has():
					return "", ErrNoAddress
				case tt.fails:
					return "", errors.New("timeout")
				}
				return "2001:db8::1", nil
			}
			for ; now.Sub(start) <= tt.until; now = now.Add(beat) {
				h.publicIPs(context.Background())
			}
			if st := h.ipState(); st.V6 != tt.wantState || !st.Checked || lookups != tt.wantLookups {
				t.Fatalf("state %+v after %d lookups, want v6 %s after %d", st, lookups, tt.wantState, tt.wantLookups)
			}
		})
	}
}
