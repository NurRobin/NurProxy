package tls

import (
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
)

type timeoutProvider struct {
	provider.Provider
	timeout time.Duration
}

func (p timeoutProvider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{ID: "t", PropagationTimeout: p.timeout}
}

func TestPropagationTimeout(t *testing.T) {
	tests := []struct {
		name string
		prov provider.Provider
		want time.Duration
	}{
		{"nil provider keeps lego default", nil, dns01.DefaultPropagationTimeout},
		{"zero keeps lego default", timeoutProvider{timeout: 0}, dns01.DefaultPropagationTimeout},
		{"provider value wins", timeoutProvider{timeout: 5 * time.Minute}, 5 * time.Minute},
		{"fake provider", fakedns.New(), 2 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, interval := legoChallengeProvider{solver: &providerSolver{provider: tt.prov}}.Timeout()
			if got != tt.want || interval != dns01.DefaultPollingInterval {
				t.Fatalf("Timeout() = %v, %v; want %v, %v", got, interval, tt.want, dns01.DefaultPollingInterval)
			}
		})
	}
	var _ challenge.ProviderTimeout = legoChallengeProvider{}
}
