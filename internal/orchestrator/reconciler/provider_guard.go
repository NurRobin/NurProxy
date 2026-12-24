package reconciler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
)

const (
	// providerPauseMax is the longest a DNS account is left alone after a
	// timeout; a shorter reconcile interval shortens it (providerPause).
	providerPauseMax = time.Minute
	// providerSlowCall is how long a call must have run for its timeout to say
	// something about the provider when the caller's own time was up as well.
	providerSlowCall = 5 * time.Second
	// rateLimitPauseMin and rateLimitPauseMax bound how long an account is left
	// alone after a 429.
	rateLimitPauseMin = time.Second
	rateLimitPauseMax = 24 * time.Hour
)

// providerPauses remembers which DNS accounts are not asked for a while: one
// that did not answer in time, so its other records do not each wait for the
// same timeout, and one whose request limit is reached.
type providerPauses struct {
	mu     sync.Mutex
	paused map[string]providerPause
}

type providerPause struct {
	until time.Time
	err   *providerPausedError
	// timeout: the account did not answer in time, as opposed to a reached
	// request limit.
	timeout bool
}

// providerPausedError is returned instead of asking a paused account.
type providerPausedError struct {
	msg   string
	cause error
	until time.Time
}

func (e *providerPausedError) Error() string { return e.msg }
func (e *providerPausedError) Unwrap() error { return e.cause }

// check returns why key is paused at now, nil when it is not. A followUp call
// is only held back by a request limit.
func (p *providerPauses) check(key string, now time.Time, followUp bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, ok := p.paused[key]
	if !ok {
		return nil
	}
	if !now.Before(ps.until) {
		delete(p.paused, key)
		return nil
	}
	if followUp && ps.timeout {
		return nil
	}
	return ps.err
}

func (p *providerPauses) pause(key string, until time.Time, timeout bool, err *providerPausedError) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.paused == nil {
		p.paused = map[string]providerPause{}
	}
	if !until.Before(p.paused[key].until) {
		p.paused[key] = providerPause{until: until, err: err, timeout: timeout}
	}
}

// followUpKey is the context key that marks a followUp call.
type followUpKey struct{}

// followUpTimeout bounds a follow-up read whose operation used up its time.
const followUpTimeout = 10 * time.Second

// followUp returns the context for a read that finds out what became of a
// change just sent to the provider. Without its answer NurProxy no longer knows
// its own record, so the read is made although the account is paused after a
// timeout, and gets time of its own when the change used up ctx's.
func followUp(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx = context.WithValue(ctx, followUpKey{}, true)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.WithTimeout(context.WithoutCancel(ctx), followUpTimeout)
	}
	return context.WithCancel(ctx)
}

// providerAccount identifies the account or server a provider config talks to:
// the provider type and the config without the zone, hashed because the config
// holds the credentials.
func providerAccount(providerType string, config json.RawMessage) string {
	var m map[string]any
	data := []byte(config)
	if json.Unmarshal(config, &m) == nil {
		delete(m, "zone_id")
		if b, err := json.Marshal(m); err == nil {
			data = b
		}
	}
	sum := sha256.Sum256(append([]byte(providerType+"\x00"), data...))
	return hex.EncodeToString(sum[:])
}

// guardedProvider is a DNS provider whose record calls fail at once while its
// account is paused (providerPauses), except follow-up reads (followUp).
type guardedProvider struct {
	provider.Provider
	r *Reconciler
}

// guardedPatcher is guardedProvider for a provider that can patch records.
type guardedPatcher struct {
	guardedProvider
	patcher provider.RecordPatcher
}

func (r *Reconciler) guardProvider(p provider.Provider) provider.Provider {
	g := guardedProvider{Provider: p, r: r}
	if patcher, ok := p.(provider.RecordPatcher); ok {
		return guardedPatcher{g, patcher}
	}
	return g
}

// call runs fn unless the account of cfg is paused, and pauses it when fn ran
// into a timeout or a request limit. A limit hit by a write only stops writes
// to that zone: providers limit writes per zone, and if the whole account is
// meant, the next read finds out.
func (g guardedProvider) call(ctx context.Context, cfg json.RawMessage, write bool, fn func() error) error {
	account := providerAccount(g.Info().ID, cfg)
	zoneWrites := ""
	now := g.r.clock()
	follow := ctx.Value(followUpKey{}) != nil
	if err := g.r.pauses.check(account, now, follow); err != nil {
		g.r.idle.unavailable(ctx, time.Time{})
		return err
	}
	if write {
		sum := sha256.Sum256(cfg)
		zoneWrites = account + "|" + hex.EncodeToString(sum[:])
		if err := g.r.pauses.check(zoneWrites, now, follow); err != nil {
			var paused *providerPausedError
			if errors.As(err, &paused) {
				g.r.idle.unavailable(ctx, paused.until)
			}
			return err
		}
	}
	g.r.idle.request(ctx, account)
	started := time.Now()
	err := fn()
	if err == nil {
		return nil
	}
	now = g.r.clock()
	if wait, limited := provider.RetryIn(err); limited {
		until := now.Add(min(max(wait, rateLimitPauseMin), rateLimitPauseMax))
		key := account
		if write {
			key = zoneWrites
			g.r.idle.unavailable(ctx, until)
		} else {
			g.r.idle.unavailable(ctx, time.Time{})
		}
		g.r.pauses.pause(key, until, false, &providerPausedError{
			msg:   fmt.Sprintf("request limit of the DNS provider %s reached, not asking it again before %s", g.Info().Name, until.UTC().Format("2006-01-02 15:04:05 UTC")),
			cause: err,
			until: until,
		})
		return err
	}
	if provider.IsUnavailable(err) {
		g.r.idle.unavailable(ctx, time.Time{})
	}
	if isTimeout(err) && (ctx.Err() == nil || time.Since(started) >= providerSlowCall) {
		g.r.pauses.pause(account, now.Add(g.r.providerPause()), true, &providerPausedError{
			msg:   fmt.Sprintf("the DNS provider %s did not answer in time, asking it again shortly: %v", g.Info().Name, err),
			cause: err,
		})
	}
	return err
}

// providerPause is how long an account that did not answer is left alone: one
// reconcile interval, so every cycle asks it once.
func (r *Reconciler) providerPause() time.Duration {
	return min(r.currentInterval(), providerPauseMax)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

func (g guardedProvider) CreateRecord(ctx context.Context, cfg json.RawMessage, rec provider.Record) (id string, err error) {
	err = g.call(ctx, cfg, true, func() error {
		id, err = g.Provider.CreateRecord(ctx, cfg, rec)
		return err
	})
	return id, err
}

func (g guardedProvider) UpdateRecord(ctx context.Context, cfg json.RawMessage, id string, rec provider.Record) error {
	return g.call(ctx, cfg, true, func() error { return g.Provider.UpdateRecord(ctx, cfg, id, rec) })
}

func (g guardedProvider) DeleteRecord(ctx context.Context, cfg json.RawMessage, id string) error {
	return g.call(ctx, cfg, true, func() error { return g.Provider.DeleteRecord(ctx, cfg, id) })
}

func (g guardedProvider) GetRecord(ctx context.Context, cfg json.RawMessage, id string) (rec *provider.Record, err error) {
	err = g.call(ctx, cfg, false, func() error {
		rec, err = g.Provider.GetRecord(ctx, cfg, id)
		return err
	})
	return rec, err
}

func (g guardedProvider) ListRecords(ctx context.Context, cfg json.RawMessage, name, recordType string) (recs []provider.Record, err error) {
	err = g.call(ctx, cfg, false, func() error {
		recs, err = g.Provider.ListRecords(ctx, cfg, name, recordType)
		return err
	})
	return recs, err
}

func (g guardedPatcher) PatchRecord(ctx context.Context, cfg json.RawMessage, id string, patch provider.RecordPatch) error {
	return g.call(ctx, cfg, true, func() error { return g.patcher.PatchRecord(ctx, cfg, id, patch) })
}
