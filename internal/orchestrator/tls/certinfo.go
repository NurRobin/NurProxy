package tls

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
)

// DryRunIssuerOrg is the issuer organization of certificates the dry-run ACME
// client mints, so views can label them instead of calling them self-signed.
const DryRunIssuerOrg = "NurProxy dry-run"

// SelfSignedIssuer is the issuer name reported for a certificate that signed
// itself; views translate it.
const SelfSignedIssuer = "self-signed"

// LeafIssuer describes who issued a stored certificate.
type LeafIssuer struct {
	// Name is a short display name, e.g. "Let's Encrypt R11".
	Name string
	// Staging is true for certificates from a CA's test environment (Let's
	// Encrypt staging), which browsers do not trust.
	Staging bool
	// DryRun is true for certificates the dry-run ACME client minted.
	DryRun bool
	// SelfSigned is true for a leaf that signed itself. Browsers warn for it;
	// dry-run certificates are never reported as self-signed.
	SelfSigned bool
}

// Trusted reports whether browsers can be expected to accept the issuer: not
// a staging CA and not self-signed. A private CA is not detected.
func (l LeafIssuer) Trusted() bool { return !l.Staging && !l.SelfSigned }

// IssuerOf reads the issuer of the first certificate in certPEM. A PEM it
// cannot parse yields a zero LeafIssuer.
func IssuerOf(certPEM []byte) LeafIssuer {
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return LeafIssuer{}
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return LeafIssuer{}
		}
		var org string
		if len(cert.Issuer.Organization) > 0 {
			org = cert.Issuer.Organization[0]
		}
		iss := describeIssuer(org, cert.Issuer.CommonName)
		if !iss.DryRun && cert.Issuer.String() == cert.Subject.String() {
			iss.Name = SelfSignedIssuer
			iss.SelfSigned = true
		}
		return iss
	}
}

// describeIssuer builds the display name from the issuer's organization and
// common name. Let's Encrypt staging marks both with "(STAGING)"; the marker
// is dropped from the name and reported as Staging instead.
func describeIssuer(org, cn string) LeafIssuer {
	staging := strings.Contains(strings.ToUpper(org+" "+cn), "(STAGING)")
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "(STAGING)", "")
		return strings.Join(strings.Fields(s), " ")
	}
	org, cn = clean(org), clean(cn)
	if org == DryRunIssuerOrg {
		return LeafIssuer{Name: org, DryRun: true}
	}
	name := org
	switch {
	case org == "":
		name = cn
	case staging:
		// Staging intermediates carry joke names ("Counterfeit Cashew R10");
		// the staging flag says all that matters.
	case cn != "" && !strings.Contains(cn, org) && !strings.Contains(cn, ".") && len(cn) <= 40:
		// Intermediate names like "R11" or "E6" identify the chain; hostnames
		// (self-signed leaf as its own issuer) would only repeat the host.
		name = org + " " + cn
	}
	return LeafIssuer{Name: name, Staging: staging}
}
