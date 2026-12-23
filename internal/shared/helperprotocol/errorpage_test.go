package helperprotocol

import (
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func errorPageApplyIntent(t *testing.T) (ApplyIntent, proxymodel.ErrorPage) {
	t.Helper()
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest("<p>down {env.HOME}</p>"), HTML: "<p>down {env.HOME}</p>"}
	route := proxymodel.Route{
		Host: "app.example.test", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}, IPAllowlist: []string{}, IPBlocklist: []string{},
		ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest},
	}
	issued := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return ApplyIntent{
		AgentID: "agent-1", HelperInstanceID: "helper-1", OperationID: "op-1", DesiredStateRevision: "revision-1",
		Resources: []string{"dom-1"}, Artifacts: []LogicalArtifact{}, DeletionSet: []ManagedDeletion{},
		Routes:          []proxymodel.RouteIntent{{ArtifactID: "dom-1", Backend: "nginx", Route: route}},
		CertificateKeep: []string{}, AuthorizationKind: AuthorizationStoredConvergence, AuthorizationEventID: "event-1",
		IssuedAt: issued.Format(time.RFC3339Nano), ExpiresAt: issued.Add(time.Minute).Format(time.RFC3339Nano),
		ErrorPages: []proxymodel.ErrorPage{page},
	}, page
}

func TestApplyIntentErrorPages(t *testing.T) {
	intent, page := errorPageApplyIntent(t)
	if err := intent.Validate(); err != nil {
		t.Fatalf("intent with error page rejected: %v", err)
	}
	payload, err := CanonicalBytes(intent)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode[ApplyIntent](payload)
	if err != nil {
		t.Fatalf("strict decode of an intent with error pages failed: %v", err)
	}
	if len(decoded.ErrorPages) != 1 || decoded.ErrorPages[0] != page {
		t.Fatalf("decoded pages = %+v", decoded.ErrorPages)
	}

	missing := intent
	missing.ErrorPages = nil
	if err := missing.Validate(); err == nil {
		t.Fatal("route referring to a page the intent does not carry accepted")
	}
	tampered := intent
	tampered.ErrorPages = []proxymodel.ErrorPage{{Digest: page.Digest, HTML: "<p>other</p>"}}
	if err := tampered.Validate(); err == nil {
		t.Fatal("page whose HTML does not match its digest accepted")
	}
	oversized := strings.Repeat("a", proxymodel.MaxErrorPageBytes+1)
	big := intent
	big.ErrorPages = append([]proxymodel.ErrorPage{}, page, proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(oversized), HTML: oversized})
	if err := big.Validate(); err == nil {
		t.Fatal("oversized page accepted")
	}
}

// TestApplyIntentWithoutErrorPagesKeepsItsBytes guards the compatibility
// rule: an intent without pages must encode exactly as before the field
// existed, so a helper that predates error pages still decodes it.
func TestApplyIntentWithoutErrorPagesKeepsItsBytes(t *testing.T) {
	intent, _ := errorPageApplyIntent(t)
	intent.ErrorPages = nil
	intent.Routes[0].Route.ErrorPage = nil
	payload, err := CanonicalBytes(intent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "error_page") || strings.Contains(string(payload), "ErrorPage") {
		t.Fatalf("intent without pages names them: %s", payload)
	}
}

func TestManagedEnvelopeBindsErrorPages(t *testing.T) {
	intent, page := errorPageApplyIntent(t)
	set := proxymodel.IntentSet{Intents: intent.Routes, ErrorPages: []proxymodel.ErrorPage{page}, CertKeep: []string{}}
	revision, err := Digest(set)
	if err != nil {
		t.Fatal(err)
	}
	intent.DesiredStateRevision = revision
	envelope := ManagedIntentSetEnvelope{IntentSet: set, Intent: Signed[ApplyIntent]{KeyID: "key-1", Envelope: NewEnvelope(MessageApplyIntent, intent), Signature: strings.Repeat("A", 86)}}
	if err := envelope.Validate(); err != nil {
		t.Fatalf("matching envelope rejected: %v", err)
	}
	other := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest("<p>x</p>"), HTML: "<p>x</p>"}
	intent.ErrorPages = append(intent.ErrorPages, other)
	envelope.Intent.Envelope = NewEnvelope(MessageApplyIntent, intent)
	if err := envelope.Validate(); err == nil {
		t.Fatal("envelope whose signed pages differ from the stream set accepted")
	}
}

// A route in maintenance names its page like an error page: the signed
// intent carries it, strict decoding accepts it, and without the page the
// intent is refused.
func TestApplyIntentMaintenance(t *testing.T) {
	intent, page := errorPageApplyIntent(t)
	intent.Routes[0].Route.ErrorPage = nil
	intent.Routes[0].Route.Maintenance = &proxymodel.Maintenance{
		PageDigest: page.Digest,
		RetryAfter: proxymodel.RetryAfterValue(time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)),
		Allow:      []string{"192.0.2.0/24"},
	}
	if err := intent.Validate(); err != nil {
		t.Fatalf("intent with maintenance rejected: %v", err)
	}
	payload, err := CanonicalBytes(intent)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode[ApplyIntent](payload)
	if err != nil {
		t.Fatalf("strict decode of an intent with maintenance failed: %v", err)
	}
	if m := decoded.Routes[0].Route.Maintenance; m == nil || m.PageDigest != page.Digest || len(m.Allow) != 1 {
		t.Fatalf("decoded maintenance = %+v", m)
	}
	missing := intent
	missing.ErrorPages = nil
	if err := missing.Validate(); err == nil {
		t.Fatal("route in maintenance without its page accepted")
	}
}

// TestApplyIntentWithoutMaintenanceKeepsItsBytes: an intent without
// maintenance encodes exactly as before the field existed, so a helper that
// predates maintenance still decodes it.
func TestApplyIntentWithoutMaintenanceKeepsItsBytes(t *testing.T) {
	intent, _ := errorPageApplyIntent(t)
	payload, err := CanonicalBytes(intent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(payload)), "maintenance") {
		t.Fatalf("intent without maintenance names it: %s", payload)
	}
}
