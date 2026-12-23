package api

import (
	"context"
	"fmt"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TunnelDomainError is a domain the tunnel of its agent cannot route, with
// the same code the REST API answers with.
type TunnelDomainError struct {
	Code     string
	Message  string
	Hostname string
}

func (e *TunnelDomainError) Error() string {
	return fmt.Sprintf("%s (%s)", e.Message, e.Code)
}

// CheckDomain runs the tunnel check of the REST API's domain create and
// update for callers without an HTTP request (the MCP server): when dom's
// server belongs to a tunnel edge, the domain's settings must work through
// the tunnel and, with zoneCheck, its zone must be one the tunnel can route.
// A refusal comes back as *TunnelDomainError; the warnings are the messages
// of hints that do not block. A missing server or agent is not an error
// here; the caller reports it.
func (s *Server) CheckDomain(ctx context.Context, dom *models.Domain, zoneCheck bool) ([]string, error) {
	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		return nil, nil
	}
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil {
		return nil, nil
	}
	te, err := s.agentTunnelEdge(agent)
	if err != nil {
		return nil, &TunnelDomainError{Code: codeTunnelCheckFailed, Message: "cannot read the agent's tunnel: " + err.Error()}
	}
	if te == nil {
		return nil, nil
	}
	warnings, ref := s.checkTunnelDomain(ctx, te, dom, zoneCheck)
	if ref != nil {
		return nil, &TunnelDomainError{Code: ref.Code, Message: ref.Message, Hostname: ref.Hostname}
	}
	var out []string
	for _, w := range warnings {
		msg := w.Message
		if w.Link != "" {
			msg += " (" + w.Link + ")"
		}
		out = append(out, msg)
	}
	return out, nil
}
