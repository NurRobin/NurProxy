package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

type retryPusher struct {
	mu     sync.Mutex
	agents []string
}

func (p *retryPusher) PushAgentRoutes(agentID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.agents = append(p.agents, agentID)
	return nil
}

type retryIssuer struct{ hosts chan string }

func (i *retryIssuer) EnsureCertForHost(_ context.Context, host string) error {
	i.hosts <- host
	return nil
}

// TestRetryDomain: a retry pushes the domain's agent, starts a DNS pass and asks
// for the certificate; an offline agent is named instead of pushed, a deleting
// or unknown domain is refused, and every retry is audited.
func TestRetryDomain(t *testing.T) {
	tests := []struct {
		name         string
		agentStatus  models.AgentStatus
		certOnly     bool
		status       models.DomainStatus
		path         string
		wantCode     int
		wantPushed   []string
		wantOffline  []string
		wantDNS      bool
		wantCertHost string
		wantMessage  string
	}{
		{"online agent: push, DNS and certificate", models.AgentStatusAdopted, false, models.DomainStatusError, "", http.StatusOK,
			[]string{"A"}, nil, true, "app.example.com", "retry started"},
		{"offline agent is named, not pushed", models.AgentStatusOffline, false, models.DomainStatusError, "", http.StatusOK,
			[]string{}, []string{"A"}, true, "app.example.com", "reconnects"},
		{"cert-only skips DNS", models.AgentStatusAdopted, true, models.DomainStatusActive, "", http.StatusOK,
			[]string{"A"}, nil, false, "app.example.com", "retry started"},
		{"deleting domain is refused", models.AgentStatusAdopted, false, models.DomainStatusDeleting, "", http.StatusConflict,
			nil, nil, false, "", "being deleted"},
		{"unknown domain", models.AgentStatusAdopted, false, models.DomainStatusError, "/api/v1/domains/9999/retry", http.StatusNotFound,
			nil, nil, false, "", "not found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			pusher := &retryPusher{}
			srv.SetAgentHub(nil, pusher)
			dnsNow := make(chan int64, 1)
			srv.SetDNSTakeover(&fakeTakeover{dnsNow: dnsNow})
			issuer := &retryIssuer{hosts: make(chan string, 1)}
			srv.SetCertIssuer(issuer)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			proxiedFixture(t, database)
			if tc.agentStatus != models.AgentStatusAdopted {
				if err := database.UpdateAgentStatus("agent-1", tc.agentStatus); err != nil {
					t.Fatal(err)
				}
			}
			dom := &models.Domain{Subdomain: "app", ZoneID: "zone-cf", ServerID: "srv-1", Port: 80, CertOnly: tc.certOnly,
				SSLMode: models.SSLModeAuto, Status: tc.status}
			if tc.certOnly {
				dom.Port = 0
			}
			if err := database.CreateDomain(dom); err != nil {
				t.Fatal(err)
			}
			path := tc.path
			if path == "" {
				path = "/api/v1/domains/" + strconv.FormatInt(dom.ID, 10) + "/retry"
			}
			w := doRequest(t, handler, "POST", path, nil, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.wantMessage) {
				t.Errorf("body %s does not contain %q", w.Body.String(), tc.wantMessage)
			}
			if tc.wantCode != http.StatusOK {
				if len(pusher.agents) != 0 {
					t.Errorf("refused retry pushed %v", pusher.agents)
				}
				return
			}
			var resp domainRetryResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if strings.Join(resp.Pushed, ",") != strings.Join(tc.wantPushed, ",") {
				t.Errorf("pushed = %v, want %v", resp.Pushed, tc.wantPushed)
			}
			if strings.Join(resp.Offline, ",") != strings.Join(tc.wantOffline, ",") {
				t.Errorf("offline = %v, want %v", resp.Offline, tc.wantOffline)
			}
			if len(pusher.agents) != len(tc.wantPushed) {
				t.Errorf("pusher called for %v, want %d agent(s)", pusher.agents, len(tc.wantPushed))
			}
			if resp.DNS != tc.wantDNS {
				t.Errorf("dns = %v, want %v", resp.DNS, tc.wantDNS)
			}
			if tc.wantDNS {
				select {
				case id := <-dnsNow:
					if id != dom.ID {
						t.Errorf("DNS pass for domain %d, want %d", id, dom.ID)
					}
				case <-time.After(2 * time.Second):
					t.Error("no DNS pass started")
				}
			}
			if tc.wantCertHost != "" {
				select {
				case host := <-issuer.hosts:
					if host != tc.wantCertHost {
						t.Errorf("issued for %q, want %q", host, tc.wantCertHost)
					}
				case <-time.After(2 * time.Second):
					t.Error("no certificate issuance asked for")
				}
			}
			entries, _, err := database.ListAuditLog(20, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, e := range entries {
				if e.Action == "retry" && e.EntityID == strconv.FormatInt(dom.ID, 10) {
					found = true
				}
			}
			if !found {
				t.Error("retry not audited")
			}
		})
	}
}
