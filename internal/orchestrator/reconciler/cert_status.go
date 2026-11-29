package reconciler

import (
	"context"
	"time"
)

// RecordCertFailure keeps the last failed issuance or renewal for host so the
// certificate views can show it (tls.CertStatusStore).
func (s *CertRenewalStore) RecordCertFailure(_ context.Context, host, detail string) error {
	return s.db.RecordCertFailure(host, detail, time.Now().UTC())
}

// ClearCertFailure forgets the host's last failure after a successful order.
func (s *CertRenewalStore) ClearCertFailure(_ context.Context, host string) error {
	return s.db.ClearCertStatus(host)
}
