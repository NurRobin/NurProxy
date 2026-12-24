package provider_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/desec"
	"github.com/NurRobin/NurProxy/internal/provider/hetzner"
)

func TestIsUnavailable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unknown", errors.New("refused"), false},
		{"not found", provider.ErrRecordNotFound, false},
		{"timeout", context.DeadlineExceeded, true},
		{"network", &net.OpError{Op: "dial", Err: errors.New("no route to host")}, true},
		{"marked", &provider.UnavailableError{Err: errors.New("EOF")}, true},
		{"desec 403", &desec.APIError{Status: 403}, false},
		{"desec 429", &desec.APIError{Status: 429}, true},
		{"desec 503", &desec.APIError{Status: 503}, true},
		{"hetzner 403", &hetzner.APIError{Status: 403}, false},
		{"hetzner 409", &hetzner.APIError{Status: 409}, true},
		{"hetzner 429", &hetzner.APIError{Status: 429}, true},
		{"hetzner 500", &hetzner.APIError{Status: 500}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = fmt.Errorf("wrapped: %w", err)
			}
			if got := provider.IsUnavailable(err); got != tc.want {
				t.Fatalf("IsUnavailable = %t, want %t", got, tc.want)
			}
		})
	}
}
