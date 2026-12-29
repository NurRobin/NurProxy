package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func testDB(t *testing.T) *db.DB {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func scrape(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(body)
}

func TestHandler_authAndContent(t *testing.T) {
	d := testDB(t)
	h := Handler(d)

	// No admin key generated → every scrape is 401 (never default-open).
	if code, _ := scrape(t, h, "np_ak_whatever"); code != http.StatusUnauthorized {
		t.Fatalf("no stored key: status = %d, want 401", code)
	}

	key := "np_ak_" + "metricstest"
	if err := d.SetSetting("admin_api_key", auth.HashToken(key)); err != nil {
		t.Fatal(err)
	}
	if code, _ := scrape(t, h, ""); code != http.StatusUnauthorized {
		t.Fatalf("missing bearer: want 401")
	}
	if code, _ := scrape(t, h, "np_ak_wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: want 401")
	}

	// Seed one agent, one domain, one cert, one backoff hold.
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "a1", FQDN: "a1.example.com", Status: models.AgentStatusAdopted}); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if err := d.UpsertCertificate(&models.Certificate{ID: "c1", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: time.Now().Add(48 * time.Hour)}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}
	if err := d.UpsertCertBackoff(&db.CertBackoff{Host: "held.example.com", Attempts: 1, NextAttemptAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("UpsertCertBackoff: %v", err)
	}
	diagnostic := recoveryMetricDiagnostic("a1", "fp-metrics")
	if err := d.UpsertDiagnostic("a1", diagnostic); err != nil {
		t.Fatalf("UpsertDiagnostic: %v", err)
	}
	operation := recoverymodel.OperationReport{
		OperationID: "op-metrics", DiagnosticID: diagnostic.ID, Action: diagnostic.ProposedAction,
		Source: recoverymodel.RequestSourceUser, State: recoverymodel.OperationStatePlanned,
		StartedAt: time.Now().UTC(),
		Steps:     []recoverymodel.Step{{Name: "planned", Summary: "requested", State: recoverymodel.OperationStatePlanned, At: time.Now().UTC()}},
	}
	operation.Steps[0].At = operation.StartedAt
	if err := d.CreateRepairOperation("a1", operation, diagnostic.ResourceFingerprint); err != nil {
		t.Fatalf("CreateRepairOperation: %v", err)
	}

	code, body := scrape(t, h, key)
	if code != http.StatusOK {
		t.Fatalf("valid key: status = %d, want 200\n%s", code, body)
	}
	for _, want := range []string{
		`nurproxy_agents_total{status="adopted"} 1`,
		`nurproxy_certificate_expiry_seconds{host="app.example.com"}`,
		`nurproxy_certificate_backoff{host="held.example.com"} 1`,
		`nurproxy_recovery_diagnostics_active{code="managed_stale_temp",ownership="nurproxy",severity="warning"} 1`,
		`nurproxy_recovery_operations_in_progress{action="remove_managed_temp"} 1`,
		`nurproxy_metrics_scrape_errors 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape output missing %q\n%s", want, body)
		}
	}
}

// Go runtime and process metrics are part of every authenticated scrape and
// stay behind the same admin-key gate as the fleet metrics.
func TestHandler_runtimeMetrics(t *testing.T) {
	d := testDB(t)
	h := Handler(d)
	key := "np_ak_" + "runtimetest"
	if err := d.SetSetting("admin_api_key", auth.HashToken(key)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		metric string
		linux  bool
	}{
		{"goroutines", "go_goroutines ", false},
		{"heap", "go_memstats_heap_alloc_bytes ", false},
		{"gc", "go_gc_duration_seconds", false},
		{"build info", "go_info{", false},
		{"rss", "process_resident_memory_bytes ", true},
		{"cpu", "process_cpu_seconds_total ", true},
		{"fds", "process_open_fds ", true},
	}

	code, body := scrape(t, h, key)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	_, unauth := scrape(t, h, "np_ak_wrong")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.linux && runtime.GOOS != "linux" {
				t.Skip("process collector reports /proc values on Linux only")
			}
			if !strings.Contains(body, tt.metric) {
				t.Errorf("scrape output missing %q", tt.metric)
			}
			if strings.Contains(unauth, tt.metric) {
				t.Errorf("unauthenticated response leaks %q", tt.metric)
			}
		})
	}
}

func recoveryMetricDiagnostic(agentID, fingerprint string) recoverymodel.Diagnostic {
	now := time.Now().UTC()
	return recoverymodel.Diagnostic{
		ID:   recoverymodel.StableDiagnosticID(agentID, recoverymodel.CodeManagedStaleTemp, fingerprint),
		Code: recoverymodel.CodeManagedStaleTemp, Subsystem: "nginx",
		Severity: recoverymodel.SeverityWarning, Ownership: recoverymodel.OwnershipNurProxy,
		Summary: "managed temp", Evidence: "managed temp exists",
		ResourceFingerprint: fingerprint, ProposedAction: recoverymodel.ActionRemoveManagedTemp,
		AutoRepairEligible: true, FirstSeenAt: now, LastSeenAt: now, Occurrences: 1,
	}
}

func TestRecoveryMetricDescriptorsStayBounded(t *testing.T) {
	descriptors := []struct {
		desc *prometheus.Desc
		want string
	}{
		{recoveryDiagnosticsActiveDesc, "variableLabels: {code,severity,ownership}"},
		{recoveryOperationsTotalDesc, "variableLabels: {action,outcome,request_source}"},
		{recoveryOperationsInProgressDesc, "variableLabels: {action}"},
		{recoveryCircuitBreakersOpenDesc, "variableLabels: {action}"},
	}
	for _, descriptor := range descriptors {
		got := descriptor.desc.String()
		if !strings.Contains(got, descriptor.want) {
			t.Fatalf("recovery descriptor labels are not exact: got %s, want %q", got, descriptor.want)
		}
		withoutExpected := strings.Replace(got, descriptor.want, "", 1)
		if strings.Contains(withoutExpected, "variableLabels:") {
			t.Fatalf("recovery descriptor has an additional label set: %s", got)
		}
	}
}

func TestRecoveryMetricsFailClosedWhenDatabaseIsUnavailable(t *testing.T) {
	d := testDB(t)
	registry := prometheus.NewRegistry()
	registry.MustRegister(&collector{db: d})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	if strings.Contains(body, "nurproxy_recovery_") {
		t.Fatalf("closed DB leaked recovery metrics: %s", body)
	}
	if !strings.Contains(body, `nurproxy_metrics_scrape_errors 5`) {
		t.Fatalf("closed DB scrape errors missing aggregate failure: %s", body)
	}
}
