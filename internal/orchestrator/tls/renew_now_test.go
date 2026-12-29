package tls

import (
	"context"
	"errors"
	"testing"
)

// statusStore adds the optional CertStatusStore half to fakeStore.
type statusStore struct {
	fakeStore
	failures map[string]string
	clears   []string
}

func (s *statusStore) RecordCertFailure(_ context.Context, host, detail string) error {
	if s.failures == nil {
		s.failures = map[string]string{}
	}
	s.failures[host] = detail
	return nil
}

func (s *statusStore) ClearCertFailure(_ context.Context, host string) error {
	s.clears = append(s.clears, host)
	delete(s.failures, host)
	return nil
}

func TestRenewer_FirstIssueAuditedAsIssued(t *testing.T) {
	tests := []struct {
		name   string
		prior  string
		action string
	}{
		{"first issuance", "", "cert_issued:a.example.com"},
		{"renewal", "OLD", "renewed:a.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &statusStore{fakeStore: fakeStore{due: []RenewTarget{
				{Host: "a.example.com", Names: []string{"a.example.com"}, Provider: newFakeProvider("TXT"), PriorCertPEM: tt.prior},
			}}}
			audit := &fakeAudit{}
			r := newRenewer(store, &fakeACME{result: &CertResult{CertPEM: []byte("C")}}, nil, audit)
			if err := r.RunOnce(context.Background()); err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if !containsEvent(audit.events, tt.action) {
				t.Errorf("audit = %v, want %s", audit.events, tt.action)
			}
			if len(store.clears) != 1 {
				t.Errorf("success should clear the host's failure record, clears = %v", store.clears)
			}
		})
	}
}

func TestRenewer_RecordsFailurePerHost(t *testing.T) {
	store := &statusStore{fakeStore: fakeStore{due: []RenewTarget{
		{Host: "rl.example.com", Names: []string{"rl.example.com"}, Provider: newFakeProvider("TXT"), PriorCertPEM: "OLD"},
	}}}
	acme := &fakeACME{err: &RateLimitError{Detail: "too many certificates"}}
	r := newRenewer(store, acme, nil, &fakeAudit{})
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("expected the rate limit to fail the scan")
	}
	if got := store.failures["rl.example.com"]; got == "" {
		t.Fatalf("failure not recorded: %v", store.failures)
	}

	// ACME not configured is not a per-host failure.
	store2 := &statusStore{fakeStore: fakeStore{due: []RenewTarget{
		{Host: "x.example.com", Names: []string{"x.example.com"}, Provider: newFakeProvider("TXT")},
	}}}
	r2 := newRenewer(store2, &fakeACME{err: ErrACMENotConfigured}, nil, &fakeAudit{})
	_ = r2.RunOnce(context.Background())
	if len(store2.failures) != 0 {
		t.Fatalf("ACME-not-configured recorded as failure: %v", store2.failures)
	}
}

func TestRenewer_RenewNow(t *testing.T) {
	fp := newFakeProvider("TXT")
	tests := []struct {
		name    string
		due     []RenewTarget
		forHost map[string]*RenewTarget
		acmeErr error
		wantErr error
		saved   int
	}{
		{
			name:  "renews a stored certificate outside the window",
			due:   []RenewTarget{{Host: "a.example.com", Names: []string{"a.example.com"}, Provider: fp, PriorCertPEM: "OLD"}},
			saved: 1,
		},
		{
			name:    "first issuance through TargetForHost",
			forHost: map[string]*RenewTarget{"a.example.com": {Host: "a.example.com", Names: []string{"a.example.com"}, Provider: fp}},
			saved:   1,
		},
		{
			name:    "nothing to renew",
			wantErr: ErrNothingToRenew,
		},
		{
			name:    "acme not configured",
			due:     []RenewTarget{{Host: "a.example.com", Names: []string{"a.example.com"}, Provider: fp, PriorCertPEM: "OLD"}},
			acmeErr: ErrACMENotConfigured,
			wantErr: ErrNothingToRenew,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeStore{due: tt.due, forHost: tt.forHost}
			acme := &fakeACME{result: &CertResult{CertPEM: []byte("C")}, err: tt.acmeErr}
			r := newRenewer(store, acme, nil, &fakeAudit{})
			err := r.RenewNow(context.Background(), "a.example.com")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("RenewNow err = %v, want %v", err, tt.wantErr)
			}
			if len(store.saved) != tt.saved {
				t.Fatalf("saved %d, want %d", len(store.saved), tt.saved)
			}
		})
	}
}
