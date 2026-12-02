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
