package tls

import "testing"

func TestDescribeIssuer(t *testing.T) {
	tests := []struct {
		name, org, cn string
		want          LeafIssuer
	}{
		{"lets encrypt", "Let's Encrypt", "R11", LeafIssuer{Name: "Let's Encrypt R11"}},
		{"staging", "(STAGING) Let's Encrypt", "(STAGING) Counterfeit Cashew R10", LeafIssuer{Name: "Let's Encrypt", Staging: true}},
		{"dry run", DryRunIssuerOrg, "app1.sandbox.test", LeafIssuer{Name: DryRunIssuerOrg, DryRun: true}},
		{"self-signed host", "Acme Corp", "app.example.com", LeafIssuer{Name: "Acme Corp"}},
		{"cn only", "", "My Root CA", LeafIssuer{Name: "My Root CA"}},
		{"cn contains org", "ZeroSSL", "ZeroSSL ECC Domain Secure Site CA", LeafIssuer{Name: "ZeroSSL"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeIssuer(tt.org, tt.cn); got != tt.want {
				t.Errorf("describeIssuer(%q, %q) = %+v, want %+v", tt.org, tt.cn, got, tt.want)
			}
		})
	}
}

func TestIssuerOfDryRunCert(t *testing.T) {
	certPEM, _, err := selfSignedCert([]string{"app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := IssuerOf(certPEM)
	if !got.DryRun || got.Name != DryRunIssuerOrg {
		t.Fatalf("IssuerOf(dry-run cert) = %+v", got)
	}
	if (IssuerOf([]byte("garbage")) != LeafIssuer{}) {
		t.Fatal("unparseable PEM should yield a zero issuer")
	}
}

func TestIssuerOfCAIssuedAndSelfSigned(t *testing.T) {
	fx := newImportFixture(t, leafOpts{names: []string{"app.example.com"}})
	if got := IssuerOf(fx.leafPEM); got.Name != "Test Import CA" || got.Staging || got.SelfSigned || !got.Trusted() {
		t.Errorf("IssuerOf(CA-issued leaf) = %+v", got)
	}
	// The fixture's CA certificate signed itself.
	if got := IssuerOf(fx.caPEM); got.Name != SelfSignedIssuer || !got.SelfSigned || got.Trusted() {
		t.Errorf("IssuerOf(self-signed) = %+v, want %q, untrusted", got, SelfSignedIssuer)
	}
	// Dry-run certificates sign themselves too but stand in for a real CA.
	dry, _, err := selfSignedCert([]string{"app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := IssuerOf(dry); got.SelfSigned || !got.Trusted() {
		t.Errorf("IssuerOf(dry-run) = %+v, want trusted, not self-signed", got)
	}
	if (LeafIssuer{Staging: true}).Trusted() {
		t.Error("staging issuer reported as trusted")
	}
}
