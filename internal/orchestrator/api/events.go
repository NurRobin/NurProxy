package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/eventhub"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
)

// eventsKeepalive is how often an idle dashboard stream gets a comment line.
// It keeps reverse proxies and NAT from closing the connection and is when
// the stream's credential is checked again.
const eventsKeepalive = 20 * time.Second

// eventsRetryMS is the reconnect delay the stream suggests to EventSource.
const eventsRetryMS = 3000

// Credential keys group a caller's event streams for the per-session limit
// and for closing them on logout.
const (
	credSessionPrefix = "session:"
	credAPIKeyPrefix  = "apikey:"
)

func sessionCredential(token string) string { return credSessionPrefix + auth.HashToken(token) }
func apiKeyCredential(id int64) string      { return credAPIKeyPrefix + strconv.FormatInt(id, 10) }

// SetEventHub replaces the hub the dashboard event stream reads from. The
// orchestrator wires the same hub into the database notifiers.
func (s *Server) SetEventHub(h *eventhub.Hub) {
	if h != nil {
		s.events = h
	}
}

// EventHub is the hub of the dashboard event stream.
func (s *Server) EventHub() *eventhub.Hub { return s.events }

// publish sends one change hint to the dashboard streams.
func (s *Server) publish(topic, id string) {
	s.events.Publish(eventhub.Event{Topic: topic, ID: id})
}

// handleEvents is the dashboard's change stream (Server-Sent Events). It
// carries hints only ({topic, id}); the dashboard reloads what changed
// through the regular endpoints, so nothing reaches the stream that the
// caller could not read anyway. A stream that fell behind gets a "resync"
// event and the page reloads everything.
//
// GET /api/v1/events  (session cookie or API key, like every dashboard read)
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	key, _ := r.Context().Value(ctxCredential).(string)
	if key == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	sub, err := s.events.Subscribe(key)
	switch {
	case errors.Is(err, eventhub.ErrLimit):
		writeError(w, http.StatusTooManyRequests, "too many event streams for this session")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "too many event streams")
		return
	}
	defer sub.Close()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-store, no-transform")
	h.Set("Connection", "keep-alive")
	// nginx (and proxies that honor it) would otherwise buffer the stream.
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprintf(w, "retry: %d\n\nevent: ready\ndata: {}\n\n", eventsRetryMS); err != nil {
		return
	}
	flusher.Flush()

	every := s.eventsKeepalive
	if every <= 0 {
		every = eventsKeepalive
	}
	ka := time.NewTicker(every)
	defer ka.Stop()
	ctx := r.Context()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-sub.Done():
			// Logout or revoked key.
			_, _ = fmt.Fprint(w, "event: expired\ndata: {}\n\n")
			flusher.Flush()
			return
		case <-sub.Resync():
			drainEvents(sub)
			_, err = fmt.Fprint(w, "event: resync\ndata: {}\n\n")
		case ev := <-sub.Events():
			err = writeChange(w, ev)
			// Send what else is queued in the same flush.
			for more := true; more && err == nil; {
				select {
				case ev := <-sub.Events():
					err = writeChange(w, ev)
				default:
					more = false
				}
			}
		case <-ka.C:
			if !s.credentialStillValid(r, key) {
				_, _ = fmt.Fprint(w, "event: expired\ndata: {}\n\n")
				flusher.Flush()
				return
			}
			_, err = fmt.Fprint(w, ": keepalive\n\n")
		}
		if err != nil {
			return
		}
		flusher.Flush()
	}
}

func writeChange(w http.ResponseWriter, ev eventhub.Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: change\ndata: %s\n\n", data)
	return err
}

// drainEvents drops what a resync supersedes.
func drainEvents(sub *eventhub.Subscription) {
	for {
		select {
		case <-sub.Events():
		default:
			return
		}
	}
}

// credentialStillValid checks the stream's credential again: an expired or
// revoked session or a deleted API key ends the stream.
func (s *Server) credentialStillValid(r *http.Request, key string) bool {
	cred, ok := s.authenticate(r)
	return ok && cred.key == key
}

// closeSessionStreams ends the event streams of every dashboard session, for
// a session-version bump (logout everywhere, password change).
func (s *Server) closeSessionStreams() {
	s.events.CloseWhere(func(k string) bool { return strings.HasPrefix(k, credSessionPrefix) })
}
