// Package cloudflare is the Cloudflare Tunnel type: remotely managed tunnels
// (config_src "cloudflare") whose ingress rules NurProxy sets over the API,
// run by cloudflared on the agent.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/tunnel"
)

const (
	defaultBaseURL = "https://api.cloudflare.com/client/v4"
	// targetSuffix: Cloudflare routes <tunnel id>.cfargotunnel.com to the
	// tunnel, for proxied records of the tunnel's own account only.
	targetSuffix = ".cfargotunnel.com"
	// maxResponse caps how much of an API answer is read.
	maxResponse = 4 << 20

	permTunnel   = "Account → Cloudflare Tunnel → Edit"
	permZoneRead = "Zone → Zone → Read"
)

var accountIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// Provider implements tunnel.Provider for Cloudflare Tunnel.
type Provider struct {
	baseURL string
	client  *http.Client
}

// New returns a Provider talking to baseURL ("" for the Cloudflare API) with
// client (nil for a client with a 30 s timeout). Tests point it at httptest.
func New(baseURL string, client *http.Client) *Provider {
	return &Provider{baseURL: strings.TrimRight(baseURL, "/"), client: client}
}

func init() {
	tunnel.Register(New("", nil))
}

type config struct {
	AccountID string `json:"account_id"`
	APIToken  string `json:"api_token"`
}

func parseConfig(raw json.RawMessage) (*config, error) {
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("cloudflare tunnel: invalid config JSON: %w", err)
	}
	c.AccountID = strings.TrimSpace(c.AccountID)
	if strings.TrimSpace(c.APIToken) == "" {
		return nil, &provider.MissingFieldError{Field: "api_token", Label: "API token"}
	}
	if c.AccountID == "" {
		return nil, &provider.MissingFieldError{Field: "account_id", Label: "Account ID"}
	}
	if !accountIDPattern.MatchString(c.AccountID) {
		return nil, fmt.Errorf("cloudflare tunnel: account ID must be 32 hexadecimal characters")
	}
	return &c, nil
}

func (p *Provider) Info() tunnel.Info {
	return tunnel.Info{
		ID:          "cloudflare",
		Name:        "Cloudflare Tunnel",
		Description: "Outbound-only tunnel run by cloudflared; Cloudflare terminates TLS",
		Website:     "https://www.cloudflare.com/products/tunnel/",
		DNS:         tunnel.DNSCNAMEProxiedSameAccount,
		// cfargotunnel.com only routes records of a Cloudflare zone in the
		// tunnel's own account.
		ZoneProviders:  []string{"cloudflare"},
		TerminatesTLS:  true,
		ClientIPHeader: "CF-Connecting-IP",
		Connector:      models.AgentFeatureTunnelCloudflared,
		ConfigFields: []provider.ConfigField{
			{Key: "account_id", Label: "Account ID", Required: true, Help: "Shown on the account's overview page in the Cloudflare dashboard", Placeholder: "0123456789abcdef0123456789abcdef"},
			{Key: "api_token", Label: "API token", Secret: true, Required: true, Help: "A token of its own, not the DNS token: it can create and delete tunnels"},
		},
		AccountFields: []string{"account_id"},
		Permissions: []string{
			permTunnel,
			permZoneRead,
			"Account resources: the account above",
			"Zone resources: the zones whose domains run through the tunnel",
		},
		SetupURL: "https://dash.cloudflare.com/?to=/:account/api-tokens",
		HelpPage: "cloudflare-tunnel",
	}
}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"account_id": {"type": "string", "description": "Cloudflare account ID (32 hex characters)"},
			"api_token": {"type": "string", "description": "API token with Cloudflare Tunnel Edit and Zone Read"}
		},
		"required": ["account_id", "api_token"]
	}`)
}

// ValidateConfig reads the account's tunnels (Cloudflare Tunnel permission)
// and its zones (Zone Read). Whether the token may also write is only known
// on the first create; a refusal there is a *tunnel.PermissionError too.
func (p *Provider) ValidateConfig(ctx context.Context, raw json.RawMessage) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if _, err := p.do(ctx, c, http.MethodGet, p.accountPath(c, "/cfd_tunnel?per_page=1&is_deleted=false"), nil, "read the account's tunnels", permTunnel); err != nil {
		return err
	}
	q := url.Values{"account.id": {c.AccountID}, "per_page": {"1"}}
	res, err := p.do(ctx, c, http.MethodGet, "/zones?"+q.Encode(), nil, "read the account's zones", permZoneRead)
	if err != nil {
		return err
	}
	var zones []cfZone
	if err := json.Unmarshal(res.Result, &zones); err != nil {
		return fmt.Errorf("cloudflare tunnel: parsing zones: %w", err)
	}
	if len(zones) == 0 {
		return &tunnel.PermissionError{Provider: "cloudflare tunnel", Op: "read any zone of the account", Need: permZoneRead,
			Detail: "the token sees no zone in this account; add the zones whose domains run through the tunnel"}
	}
	return nil
}

type cfTunnel struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	DeletedAt *time.Time `json:"deleted_at"`
	Token     string     `json:"token"`
}

func (p *Provider) EnsureTunnel(ctx context.Context, raw json.RawMessage, spec tunnel.Spec) (tunnel.Tunnel, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return tunnel.Tunnel{}, err
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" {
		return tunnel.Tunnel{}, errors.New("cloudflare tunnel: tunnel name is required")
	}
	if spec.ExistingID != "" {
		t, err := p.getTunnel(ctx, c, spec.ExistingID)
		switch {
		case err == nil && t.DeletedAt == nil:
			return p.withToken(ctx, c, t.ID)
		case err != nil && !errors.Is(err, tunnel.ErrTunnelNotFound):
			return tunnel.Tunnel{}, err
		}
	}
	// A tunnel of that name left over from an earlier run is taken over
	// instead of failing on the duplicate name.
	q := url.Values{"name": {spec.Name}, "is_deleted": {"false"}}
	res, err := p.do(ctx, c, http.MethodGet, p.accountPath(c, "/cfd_tunnel?"+q.Encode()), nil, "read the account's tunnels", permTunnel)
	if err != nil {
		return tunnel.Tunnel{}, err
	}
	var found []cfTunnel
	if err := json.Unmarshal(res.Result, &found); err != nil {
		return tunnel.Tunnel{}, fmt.Errorf("cloudflare tunnel: parsing tunnel list: %w", err)
	}
	for _, t := range found {
		if t.Name == spec.Name && t.DeletedAt == nil {
			return p.withToken(ctx, c, t.ID)
		}
	}
	body, _ := json.Marshal(map[string]string{"name": spec.Name, "config_src": "cloudflare"})
	res, err = p.do(ctx, c, http.MethodPost, p.accountPath(c, "/cfd_tunnel"), body, "create tunnels", permTunnel)
	if err != nil {
		return tunnel.Tunnel{}, err
	}
	var created cfTunnel
	if err := json.Unmarshal(res.Result, &created); err != nil || created.ID == "" {
		return tunnel.Tunnel{}, fmt.Errorf("cloudflare tunnel: create answered without a tunnel ID")
	}
	if created.Token == "" {
		return p.withToken(ctx, c, created.ID)
	}
	return tunnel.Tunnel{ID: created.ID, Target: created.ID + targetSuffix, ConnectorToken: created.Token}, nil
}

func (p *Provider) getTunnel(ctx context.Context, c *config, id string) (*cfTunnel, error) {
	res, err := p.do(ctx, c, http.MethodGet, p.tunnelPath(c, id, ""), nil, "read the tunnel", permTunnel)
	if err != nil {
		return nil, err
	}
	var t cfTunnel
	if err := json.Unmarshal(res.Result, &t); err != nil {
		return nil, fmt.Errorf("cloudflare tunnel: parsing tunnel: %w", err)
	}
	return &t, nil
}

func (p *Provider) withToken(ctx context.Context, c *config, id string) (tunnel.Tunnel, error) {
	res, err := p.do(ctx, c, http.MethodGet, p.tunnelPath(c, id, "/token"), nil, "read the tunnel's connector token", permTunnel)
	if err != nil {
		return tunnel.Tunnel{}, err
	}
	var token string
	if err := json.Unmarshal(res.Result, &token); err != nil || token == "" {
		return tunnel.Tunnel{}, fmt.Errorf("cloudflare tunnel: token answer carries no token")
	}
	return tunnel.Tunnel{ID: id, Target: id + targetSuffix, ConnectorToken: token}, nil
}

type ingressRule struct {
	Hostname      string         `json:"hostname,omitempty"`
	Service       string         `json:"service"`
	OriginRequest *originRequest `json:"originRequest,omitempty"`
}

type originRequest struct {
	OriginServerName string `json:"originServerName,omitempty"`
}

// SetRoutes replaces the tunnel's remote configuration. Cloudflare requires a
// catch-all as the last rule; it answers 404 for every other hostname.
func (p *Provider) SetRoutes(ctx context.Context, raw json.RawMessage, tunnelID string, routes []tunnel.Route) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if err := tunnel.ValidateRoutes(routes); err != nil {
		return err
	}
	sorted := append([]tunnel.Route(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Hostname < sorted[j].Hostname })
	ingress := make([]ingressRule, 0, len(sorted)+1)
	for _, r := range sorted {
		rule := ingressRule{Hostname: strings.ToLower(r.Hostname), Service: r.Service}
		if r.OriginServerName != "" {
			rule.OriginRequest = &originRequest{OriginServerName: r.OriginServerName}
		}
		ingress = append(ingress, rule)
	}
	ingress = append(ingress, ingressRule{Service: "http_status:404"})
	body, err := json.Marshal(map[string]any{"config": map[string]any{"ingress": ingress}})
	if err != nil {
		return fmt.Errorf("cloudflare tunnel: encoding configuration: %w", err)
	}
	_, err = p.do(ctx, c, http.MethodPut, p.tunnelPath(c, tunnelID, "/configurations"), body, "change the tunnel's configuration", permTunnel)
	return err
}

type cfZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

// CheckHostname reads the hostname's zone with the tunnel token and compares
// its account with the tunnel's. A zone the token cannot read counts as
// another account: a zone outside the account cannot be routed either way.
func (p *Provider) CheckHostname(ctx context.Context, raw json.RawMessage, tunnelID, hostname string, zone tunnel.ZoneRef) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if err := tunnel.CheckZoneProvider(p.Info(), hostname, zone); err != nil {
		return err
	}
	notInAccount := func(detail string) error {
		return &tunnel.ZoneError{Code: tunnel.CodeZoneNotInAccount, Hostname: hostname, Zone: zone.Name, Detail: detail}
	}
	var z cfZone
	if zone.ExternalID != "" {
		res, err := p.do(ctx, c, http.MethodGet, "/zones/"+url.PathEscape(zone.ExternalID), nil, "read the zone", permZoneRead)
		var pe *tunnel.PermissionError
		switch {
		case errors.As(err, &pe), errors.Is(err, tunnel.ErrTunnelNotFound):
			return notInAccount("the tunnel token cannot read this zone")
		case err != nil:
			return err
		}
		if err := json.Unmarshal(res.Result, &z); err != nil {
			return fmt.Errorf("cloudflare tunnel: parsing zone: %w", err)
		}
	} else {
		q := url.Values{"name": {zone.Name}, "account.id": {c.AccountID}}
		res, err := p.do(ctx, c, http.MethodGet, "/zones?"+q.Encode(), nil, "read the zone", permZoneRead)
		if err != nil {
			return err
		}
		var zones []cfZone
		if err := json.Unmarshal(res.Result, &zones); err != nil {
			return fmt.Errorf("cloudflare tunnel: parsing zones: %w", err)
		}
		if len(zones) == 0 {
			return notInAccount("the tunnel's account has no zone of this name, or the token cannot read it")
		}
		z = zones[0]
	}
	if !strings.EqualFold(z.Account.ID, c.AccountID) {
		return notInAccount("the zone belongs to another Cloudflare account")
	}
	return nil
}

type cfClient struct {
	Conns []struct {
		IsPendingReconnect bool `json:"is_pending_reconnect"`
	} `json:"conns"`
}

func (p *Provider) Status(ctx context.Context, raw json.RawMessage, tunnelID string) (tunnel.Status, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return tunnel.Status{}, err
	}
	t, err := p.getTunnel(ctx, c, tunnelID)
	if err != nil {
		return tunnel.Status{}, err
	}
	if t.DeletedAt != nil {
		return tunnel.Status{}, tunnel.ErrTunnelNotFound
	}
	st := tunnel.Status{State: mapState(t.Status)}
	if st.State == tunnel.StateUnknown {
		st.Detail = "Cloudflare reports status " + fmt.Sprintf("%q", t.Status)
	}
	// The tunnel object's connection list is deprecated; the connections
	// endpoint has it. Disconnected connections Cloudflare still tracks for
	// a fast reconnect do not count.
	res, err := p.do(ctx, c, http.MethodGet, p.tunnelPath(c, tunnelID, "/connections"), nil, "read the tunnel's connections", permTunnel)
	if err != nil {
		return st, err
	}
	var clients []cfClient
	if err := json.Unmarshal(res.Result, &clients); err != nil {
		return st, fmt.Errorf("cloudflare tunnel: parsing connections: %w", err)
	}
	for _, cl := range clients {
		for _, conn := range cl.Conns {
			if !conn.IsPendingReconnect {
				st.Connections++
			}
		}
	}
	return st, nil
}

func mapState(s string) tunnel.State {
	switch s {
	case "inactive":
		return tunnel.StateInactive
	case "healthy":
		return tunnel.StateHealthy
	case "degraded":
		return tunnel.StateDegraded
	case "down":
		return tunnel.StateDown
	}
	return tunnel.StateUnknown
}

// DeleteTunnel drops the tunnel's connections first: Cloudflare refuses to
// delete a tunnel that still has active ones.
func (p *Provider) DeleteTunnel(ctx context.Context, raw json.RawMessage, tunnelID string) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if _, err := p.do(ctx, c, http.MethodDelete, p.tunnelPath(c, tunnelID, "/connections"), nil, "remove the tunnel's connections", permTunnel); err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	if _, err := p.do(ctx, c, http.MethodDelete, p.tunnelPath(c, tunnelID, ""), nil, "delete tunnels", permTunnel); err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	return nil
}

// --- HTTP ---

func (p *Provider) accountPath(c *config, rest string) string {
	return "/accounts/" + url.PathEscape(c.AccountID) + rest
}

func (p *Provider) tunnelPath(c *config, tunnelID, rest string) string {
	return p.accountPath(c, "/cfd_tunnel/"+url.PathEscape(tunnelID)+rest)
}

type cfResponse struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// do sends one API request. 401 and 403 become a *tunnel.PermissionError
// naming need, 404 tunnel.ErrTunnelNotFound. The token never appears in an
// error.
func (p *Provider) do(ctx context.Context, c *config, method, path string, body []byte, op, need string) (*cfResponse, error) {
	base := p.baseURL
	if base == "" {
		base = defaultBaseURL
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return nil, fmt.Errorf("cloudflare tunnel: building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.APIToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := p.client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare tunnel: %s: %w", op, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("cloudflare tunnel: %s: reading answer: %w", op, err)
	}
	var res cfResponse
	parseErr := json.Unmarshal(raw, &res)
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, &tunnel.PermissionError{Provider: "cloudflare tunnel", Op: op, Need: need, Detail: errorText(res.Errors, resp.Status)}
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", tunnel.ErrTunnelNotFound, errorText(res.Errors, resp.Status))
	case parseErr != nil:
		return nil, fmt.Errorf("cloudflare tunnel: %s: unexpected answer (%s)", op, resp.Status)
	case !res.Success || resp.StatusCode >= 300:
		return nil, fmt.Errorf("cloudflare tunnel: %s: %s", op, errorText(res.Errors, resp.Status))
	}
	return &res, nil
}

func errorText(errs []cfError, status string) string {
	if len(errs) == 0 {
		return status
	}
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, fmt.Sprintf("[%d] %s", e.Code, e.Message))
	}
	return strings.Join(parts, "; ")
}
