// Package webhook delivers notifier events as HTTP POSTs to an operator-
// configured URL (#72). The payload is the raw event JSON by default, or a
// chat-ready message for ntfy, Discord or Slack. Optional HMAC-SHA256 signing
// lets the receiver authenticate the payload; short retries smooth transient
// receiver blips.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
)

// SignatureHeader carries the hex HMAC-SHA256 of the request body, keyed with
// the operator's webhook secret ("sha256=<hex>"). Absent when no secret is set.
const SignatureHeader = "X-NurProxy-Signature"

// requestTimeout bounds one delivery attempt.
const requestTimeout = 10 * time.Second

// maxAttempts is how often a delivery is tried before the event is dropped
// (the dispatcher logs the drop). Webhooks are best-effort; a receiver that
// is down for longer misses events by design.
const maxAttempts = 3

// Sink posts events to a webhook URL. Config is resolved lazily per delivery
// so settings changes (URL, secret) take effect without a restart — and an
// empty URL simply skips delivery (the "notifier off" state).
type Sink struct {
	// resolve returns the current (url, secret). Empty url disables delivery.
	resolve func() (url, secret string)
	// format returns the current payload format; nil means FormatGeneric.
	format func() string
	client *http.Client
}

// New builds a webhook sink. resolve is consulted on every delivery.
func New(resolve func() (url, secret string)) *Sink {
	return &Sink{
		resolve: resolve,
		client:  &http.Client{Timeout: requestTimeout},
	}
}

// WithFormat wires a provider for the payload format (see Format*), consulted
// on every delivery like the URL. Returns the receiver for chaining.
func (s *Sink) WithFormat(fn func() string) *Sink {
	s.format = fn
	return s
}

// Notify posts the event in the configured format. A 2xx response is success;
// anything else is retried (with a short pause) up to maxAttempts within ctx.
func (s *Sink) Notify(ctx context.Context, ev notifier.Event) error {
	url, secret := s.resolve()
	if strings.TrimSpace(url) == "" {
		return nil // no webhook configured — the disabled state, not an error
	}
	format := FormatGeneric
	if s.format != nil {
		format = s.format()
	}
	req, err := buildPayload(format, ev)
	if err != nil {
		return err
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := s.post(ctx, url, secret, req); err != nil {
			lastErr = err
			if attempt == maxAttempts {
				break
			}
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
			continue
		}
		return nil
	}
	return lastErr
}

// Config is one complete webhook destination, used by Send.
type Config struct {
	URL    string
	Secret string
	Format string
}

// Send delivers ev to cfg exactly once, without retries, and reports the
// receiver's answer. It backs the dashboard's "Send test" button, where the
// operator wants the real result right away rather than a retried delivery.
func Send(ctx context.Context, cfg Config, ev notifier.Event) error {
	if strings.TrimSpace(cfg.URL) == "" {
		return fmt.Errorf("webhook: no URL configured")
	}
	req, err := buildPayload(cfg.Format, ev)
	if err != nil {
		return err
	}
	s := &Sink{client: &http.Client{Timeout: requestTimeout}}
	return s.post(ctx, cfg.URL, cfg.Secret, req)
}

func (s *Sink) post(ctx context.Context, url, secret string, p payload) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(p.body))
	if err != nil {
		return fmt.Errorf("webhook: building request: %w", err)
	}
	req.Header.Set("Content-Type", p.contentType)
	req.Header.Set("User-Agent", "nurproxy-webhook")
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(p.body)
		req.Header.Set(SignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// The client's error quotes the request URL, and with ntfy, Discord
		// and Slack the URL is the credential. Keep only the cause, so the
		// error can be logged and stored.
		var ue *neturl.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("webhook: delivering: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// StatusError is a delivery the receiver answered with a status other than
// 2xx.
type StatusError struct {
	Code int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("webhook: receiver returned %d", e.Code)
}
