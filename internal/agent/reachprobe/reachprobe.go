// Package reachprobe is the agent's side of the reachability check.
//
// As the checked agent (Responder): for a "reach_probe" stream event the
// built-in Caddy serves the event's answer under models.ReachProbePath+nonce
// for the event's TTL, and the agent confirms over POST
// /api/v1/agents/{id}/reach/ready so the orchestrator knows when to dial. In
// existing mode no route is added; the orchestrator then checks the TLS
// certificate of an active domain instead.
//
// As a peer prober (Prober): for a "reach_probe_run" event the agent checks
// another agent from its own network and reports over POST .../reach/report.
package reachprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Routes is the part of the agent's proxy holder the responder uses.
type Routes interface {
	// InsertRouteFirst puts a route in front of the domain routes; it fails
	// when the current backend is not the built-in Caddy.
	InsertRouteFirst(ctx context.Context, route json.RawMessage) error
	RemoveRoute(ctx context.Context, routeID string) error
	Mode() string
}

// Reporter delivers the ready message to the orchestrator.
type Reporter func(ctx context.Context, ready models.ReachProbeReady) error

// Limits on what one orchestrator may ask for. A probe route is cheap, but
// the stream must not be able to fill the proxy with them.
const (
	maxActive    = 4
	maxPerMinute = 10
)

// Responder handles reach_probe events. The zero value is not usable; use New.
type Responder struct {
	ctx    context.Context
	routes Routes
	report Reporter
	// ports returns the built-in Caddy's HTTP and HTTPS port.
	ports func() (int, int)
	// simulated is the dry-run outcome per family (NP_DRY_RUN_REACH).
	simulated map[string]string
	now       func() time.Time

	mu     sync.Mutex
	active map[string]*probe
	recent []time.Time
}

type probe struct {
	answer string
	timer  *time.Timer
}

// New returns a responder; ctx bounds its calls to the proxy and the
// orchestrator. ports may be nil (80/443).
func New(ctx context.Context, routes Routes, report Reporter, ports func() (int, int)) *Responder {
	return &Responder{
		ctx: ctx, routes: routes, report: report, ports: ports,
		now: time.Now, active: map[string]*probe{},
	}
}

// WithSimulation makes a dry-run agent report the given outcomes per family.
func (r *Responder) WithSimulation(sim map[string]string) *Responder {
	r.simulated = sim
	return r
}

// RouteID is the Caddy @id of the probe route for nonce.
func RouteID(nonce string) string { return "nurproxy-reach-" + nonce }

// Route returns the Caddy route that answers the probe. Nonce and answer are
// validated hex, so neither can carry a Caddy placeholder into the body.
func Route(nonce, answer string) json.RawMessage {
	route := map[string]any{
		"@id":   RouteID(nonce),
		"match": []any{map[string]any{"path": []string{models.ReachProbePath + nonce}}},
		"handle": []any{map[string]any{
			"handler":     "static_response",
			"status_code": 200,
			"body":        answer,
			"headers": map[string][]string{
				"Content-Type":  {"text/plain; charset=utf-8"},
				"Cache-Control": {"no-store"},
			},
		}},
		"terminal": true,
	}
	data, _ := json.Marshal(route)
	return data
}

// Handle starts answering req and returns at once; the route goes live and
// the ready message is sent in the background. Invalid or excess requests
// are dropped with a log line: the orchestrator then times out and reports
// the identity as unknown.
func (r *Responder) Handle(req models.ReachProbeRequest) {
	if !req.Valid() {
		log.Printf("Reach probe: ignoring malformed request")
		return
	}
	if !r.admit(req.Nonce) {
		log.Printf("Reach probe: too many probes, ignoring one")
		return
	}
	go r.serve(req)
}

// admit applies the limits and reserves the nonce.
func (r *Responder) admit(nonce string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	kept := r.recent[:0]
	for _, t := range r.recent {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	r.recent = kept
	if _, dup := r.active[nonce]; dup || len(r.active) >= maxActive || len(r.recent) >= maxPerMinute {
		return false
	}
	r.recent = append(r.recent, now)
	r.active[nonce] = &probe{}
	return true
}

func (r *Responder) serve(req models.ReachProbeRequest) {
	ready := models.ReachProbeReady{Nonce: req.Nonce, Mode: r.routes.Mode(), Simulated: r.simulated}
	if r.ports != nil {
		ready.HTTPPort, ready.HTTPSPort = r.ports()
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if ready.Mode == "existing" {
		r.forget(req.Nonce)
	} else if err := r.routes.InsertRouteFirst(ctx, Route(req.Nonce, req.Answer)); err != nil {
		r.forget(req.Nonce)
		ready.Error = err.Error()
		log.Printf("Reach probe: could not add the probe route: %v", err)
	} else {
		ready.Installed = true
		r.mu.Lock()
		if p, ok := r.active[req.Nonce]; ok {
			p.answer = req.Answer
			p.timer = time.AfterFunc(time.Duration(req.TTL)*time.Second, func() { r.remove(req.Nonce) })
		}
		r.mu.Unlock()
	}
	if r.report == nil {
		return
	}
	if err := r.report(ctx, ready); err != nil {
		log.Printf("Reach probe: could not confirm the probe: %v", err)
	}
}

// forget drops a reservation that never got a route.
func (r *Responder) forget(nonce string) {
	r.mu.Lock()
	delete(r.active, nonce)
	r.mu.Unlock()
}

// remove takes the probe route down. It is safe to call more than once.
func (r *Responder) remove(nonce string) {
	r.mu.Lock()
	p, ok := r.active[nonce]
	delete(r.active, nonce)
	r.mu.Unlock()
	if !ok {
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.routes.RemoveRoute(ctx, RouteID(nonce)); err != nil && !isNotFound(err) {
		log.Printf("Reach probe: could not remove the probe route: %v", err)
	}
}

// Reinstall puts the live probe routes back after a full route apply, which
// clears every route on the built-in Caddy.
func (r *Responder) Reinstall(ctx context.Context) {
	r.mu.Lock()
	routes := make(map[string]string, len(r.active))
	for nonce, p := range r.active {
		if p.answer != "" {
			routes[nonce] = p.answer
		}
	}
	r.mu.Unlock()
	for nonce, answer := range routes {
		_ = r.routes.RemoveRoute(ctx, RouteID(nonce))
		if err := r.routes.InsertRouteFirst(ctx, Route(nonce, answer)); err != nil {
			log.Printf("Reach probe: could not restore the probe route: %v", err)
		}
	}
}

// Active reports how many probe routes are live or being set up (tests).
func (r *Responder) Active() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.active)
}

func isNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "404")
}

// ParseSimulation reads NP_DRY_RUN_REACH, e.g. "v4:down,v6:up". Families are
// v4 and v6; outcomes are up, down (timeout), refused, timeout and foreign.
// An empty spec is no simulation.
func ParseSimulation(spec string) (map[string]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(spec, ",") {
		family, outcome, ok := strings.Cut(strings.TrimSpace(part), ":")
		family, outcome = strings.TrimSpace(family), strings.TrimSpace(outcome)
		if !ok || (family != "v4" && family != "v6") {
			return nil, fmt.Errorf("NP_DRY_RUN_REACH: %q is not v4:<outcome> or v6:<outcome>", part)
		}
		switch outcome {
		case models.ReachSimUp, models.ReachSimDown, models.ReachSimRefused, models.ReachSimTimeout, models.ReachSimForeign:
		default:
			return nil, fmt.Errorf("NP_DRY_RUN_REACH: unknown outcome %q (up, down, refused, timeout, foreign)", outcome)
		}
		out[family] = outcome
	}
	return out, nil
}

// HTTPReporter posts the ready message to the orchestrator.
func HTTPReporter(orchestratorURL, agentID, token string) Reporter {
	post := poster(orchestratorURL, agentID, token, "/reach/ready")
	return func(ctx context.Context, ready models.ReachProbeReady) error { return post(ctx, ready) }
}

// HTTPRunReporter posts a prober's report to the orchestrator.
func HTTPRunReporter(orchestratorURL, agentID, token string) RunReporter {
	post := poster(orchestratorURL, agentID, token, "/reach/report")
	return func(ctx context.Context, report models.ReachProbeReport) error { return post(ctx, report) }
}

func poster(orchestratorURL, agentID, token, path string) func(context.Context, any) error {
	url := strings.TrimRight(orchestratorURL, "/") + "/api/v1/agents/" + agentID + path
	cli := &http.Client{Timeout: 10 * time.Second}
	return func(ctx context.Context, v any) error {
		body, err := json.Marshal(v)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := cli.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return errors.New("orchestrator answered " + resp.Status)
		}
		return nil
	}
}
