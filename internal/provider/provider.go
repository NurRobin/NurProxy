package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ErrRecordNotFound signals that a record a caller tried to read or delete does
// not exist at the provider. Providers should wrap it (errors.Is-detectable)
// only for the specific "record does not exist" API response — NOT for transient
// or auth errors — so callers can treat a delete of an already-absent record as
// success (idempotent teardown) without masking real failures. For Cloudflare
// this is HTTP 404 with API error code 81044.
var ErrRecordNotFound = errors.New("provider: dns record not found")

// ErrUnreadableRecords signals that a name holds records the server does not
// return to queries. ListRecords returns the readable ones along with it, so a
// caller that only needs those can go on. One that needs the name to itself,
// for a CNAME, must stop.
var ErrUnreadableRecords = errors.New("the name has records of a type that the server does not return to queries")

type Provider interface {
	Info() ProviderInfo
	ConfigSchema() json.RawMessage
	ValidateConfig(ctx context.Context, config json.RawMessage) error
	ListZones(ctx context.Context, config json.RawMessage) ([]Zone, error)
	CreateRecord(ctx context.Context, config json.RawMessage, record Record) (string, error)
	UpdateRecord(ctx context.Context, config json.RawMessage, recordID string, record Record) error
	DeleteRecord(ctx context.Context, config json.RawMessage, recordID string) error
	GetRecord(ctx context.Context, config json.RawMessage, recordID string) (*Record, error)
	// ListRecords returns the records in the zone matching name (the FQDN). When
	// recordType is non-empty it further filters by type (A, AAAA, CNAME, ...).
	// It lets the reconciler look a record up by name BEFORE creating one, so a
	// record left over from a prior run (or created by the operator) is adopted or
	// reported as a conflict instead of triggering the provider's "already exists"
	// error. Returned records carry their provider ID so the caller can adopt them.
	// With ErrUnreadableRecords the returned records are valid but incomplete.
	ListRecords(ctx context.Context, config json.RawMessage, name, recordType string) ([]Record, error)
}

type ProviderInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Website     string   `json:"website"`
	RecordTypes []string `json:"record_types"`
	// SupportsProxied reports whether Record.Proxied means anything for this
	// provider (Cloudflare's orange cloud). Providers without it must never be
	// asked to create a proxied record.
	SupportsProxied bool `json:"supports_proxied"`
	// ConfigFields describes the settings an operator enters for this provider,
	// in display order. The dashboard builds its form from them, so a provider
	// needs no dashboard code of its own. zone_id is not listed: NurProxy sets
	// it per zone.
	ConfigFields []ConfigField `json:"config_fields"`
	// Permissions lists, one line each, what the credentials need to be allowed
	// to do. The dashboard shows them next to the form.
	Permissions []string `json:"permissions"`
	// SetupURL is the provider's page where the credentials are created, shown
	// as a link next to the form. HelpPage is the slug of the NurProxy wiki
	// page that walks through it. Both are optional.
	SetupURL string `json:"setup_url,omitempty"`
	HelpPage string `json:"help_page,omitempty"`
	// ListsZones reports whether ListZones can enumerate the zones the
	// credentials reach. Without it the operator types zone names in, and the
	// zone's external ID is its name.
	ListsZones bool `json:"lists_zones"`
	// UniqueZoneIDs reports whether a zone's external ID names one zone across
	// all accounts of this provider (Cloudflare). Elsewhere the ID is the zone
	// name, and two servers or accounts may each hold a zone of that name.
	UniqueZoneIDs bool `json:"-"`
	// ApexCNAME reports whether the provider accepts a CNAME at the zone apex
	// (Cloudflare flattens it). Without it a domain on the apex is refused,
	// since every domain record NurProxy writes is a CNAME.
	ApexCNAME bool `json:"apex_cname"`
	// PropagationTimeout is how long DNS-01 waits for a challenge record to be
	// visible. Zero keeps the ACME client's default.
	PropagationTimeout time.Duration `json:"-"`
	// MinTTL is the shortest TTL in seconds the provider accepts; 0 means no
	// limit beyond its own default. NurProxy asks for a short TTL on records
	// that must move fast (DDNS anchors, failover CNAMEs) and raises it to
	// this floor first (ClampTTL).
	MinTTL int `json:"min_ttl,omitempty"`
	// IdleReadsPerDay is how many requests per day and account NurProxy may
	// spend on looking for drift, that is on reading records whose wanted
	// state did not change. The records of an account share it, so each is
	// checked less often the more there are. Set it well below the provider's
	// own limit: changes, failover and DNS-01 use the same one. 0 means no
	// limit worth caring about; every reconcile cycle then reads every record.
	IdleReadsPerDay int `json:"-"`
	// FewWrites says that the provider allows less than a write per minute over
	// a day. While it answers reads but fails to write, NurProxy then tries
	// writing less and less often instead of every minute.
	FewWrites bool `json:"-"`
}

// RateLimitError is implemented by the errors of providers that know how long
// the caller has to wait after a request was refused because of a limit
// (HTTP 429). ok is false for an error of another kind.
type RateLimitError interface {
	error
	RetryIn() (wait time.Duration, ok bool)
}

// RetryIn returns how long to leave the account alone when err says that a
// request limit is reached.
func RetryIn(err error) (time.Duration, bool) {
	var rl RateLimitError
	if errors.As(err, &rl) {
		return rl.RetryIn()
	}
	return 0, false
}

// UnavailableError wraps the failure to get a usable answer from a provider:
// it could not be reached, or what came back was not an answer of its API.
type UnavailableError struct{ Err error }

func (e *UnavailableError) Error() string { return e.Err.Error() }
func (e *UnavailableError) Unwrap() error { return e.Err }

// Unavailable is always true. An error type that covers more than outages
// implements the method as well and tells them apart (IsUnavailable).
func (e *UnavailableError) Unavailable() bool { return true }

// IsUnavailable reports whether err comes from an outage or a reached request
// limit, as opposed to the provider refusing this very request: the same
// request can work as soon as the provider does again. Errors of a kind it does
// not know count as a refusal, so a provider with an IdleReadsPerDay has to
// mark its server errors (UnavailableError or an Unavailable method).
func IsUnavailable(err error) bool {
	if _, limited := RetryIn(err); limited {
		return true
	}
	var u interface{ Unavailable() bool }
	if errors.As(err, &u) && u.Unavailable() {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// singleAttemptKey is the context key of WithSingleAttempt.
type singleAttemptKey struct{}

// WithSingleAttempt returns a context for a request during a known outage: the
// provider should not repeat it on a server error, the caller asks again later.
func WithSingleAttempt(ctx context.Context) context.Context {
	return context.WithValue(ctx, singleAttemptKey{}, true)
}

// SingleAttempt reports whether ctx comes from WithSingleAttempt.
func SingleAttempt(ctx context.Context) bool {
	return ctx.Value(singleAttemptKey{}) != nil
}

// ConfigField is one setting of a provider's config object.
type ConfigField struct {
	// Key is the JSON key in the provider config.
	Key   string `json:"key"`
	Label string `json:"label"`
	// Secret fields are entered as passwords, never sent back by the API, and
	// keep their stored value when an edit leaves them empty.
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
	Help     string `json:"help,omitempty"`
	// Placeholder is an example value shown in the empty input.
	Placeholder string `json:"placeholder,omitempty"`
}

// CheckRequiredConfig reports the first required field of info that config
// leaves out or sets to an empty string. Values that are not strings count as
// set.
func CheckRequiredConfig(info ProviderInfo, config json.RawMessage) error {
	var m map[string]any
	if len(config) > 0 {
		if err := json.Unmarshal(config, &m); err != nil {
			return fmt.Errorf("config is not a JSON object: %w", err)
		}
	}
	for _, f := range info.ConfigFields {
		if !f.Required {
			continue
		}
		v, ok := m[f.Key]
		if s, isString := v.(string); !ok || v == nil || (isString && strings.TrimSpace(s) == "") {
			return &MissingFieldError{Field: f.Key, Label: f.Label}
		}
	}
	return nil
}

// MissingFieldError names a required config field that was left empty.
type MissingFieldError struct {
	Field string
	Label string
}

func (e *MissingFieldError) Error() string {
	return fmt.Sprintf("%s (%s) is required", e.Label, e.Field)
}

// KeepSecrets returns incoming with every secret field that it leaves out or
// sets to "" taken from stored, so an edit that changes only the server
// address keeps the stored key. Fields that are not declared secret are taken
// from incoming as they are.
func KeepSecrets(info ProviderInfo, stored, incoming json.RawMessage) (json.RawMessage, error) {
	var in map[string]any
	if err := json.Unmarshal(incoming, &in); err != nil {
		return nil, fmt.Errorf("config is not a JSON object: %w", err)
	}
	if in == nil {
		in = map[string]any{}
	}
	var old map[string]any
	if len(stored) > 0 {
		if err := json.Unmarshal(stored, &old); err != nil {
			return nil, fmt.Errorf("stored config is not a JSON object: %w", err)
		}
	}
	for _, f := range info.ConfigFields {
		if !f.Secret {
			continue
		}
		if s, ok := in[f.Key].(string); ok && s != "" {
			continue
		}
		if v, ok := old[f.Key]; ok {
			in[f.Key] = v
		}
	}
	return json.Marshal(in)
}

// PublicConfig returns the values of the non-secret declared fields in
// config, for an edit form to start from. Secret fields and keys the provider
// does not declare are left out.
func PublicConfig(info ProviderInfo, config json.RawMessage) map[string]any {
	out := map[string]any{}
	var m map[string]any
	if json.Unmarshal(config, &m) != nil {
		return out
	}
	for _, f := range info.ConfigFields {
		if f.Secret {
			continue
		}
		if v, ok := m[f.Key]; ok {
			out[f.Key] = v
		}
	}
	return out
}

// ClampTTL returns ttl raised to the provider's MinTTL. 0 (provider default)
// stays 0.
func (i ProviderInfo) ClampTTL(ttl int) int {
	if ttl > 0 && ttl < i.MinTTL {
		return i.MinTTL
	}
	return ttl
}

// RecordPatch names the record fields NurProxy owns and wants changed. Nil
// fields are left alone, and so is everything the provider stores beyond them
// (Cloudflare comments, tags, per-record settings).
type RecordPatch struct {
	Content *string `json:"content,omitempty"`
	Proxied *bool   `json:"proxied,omitempty"`
	TTL     *int    `json:"ttl,omitempty"`
}

// Empty reports whether the patch changes nothing.
func (p RecordPatch) Empty() bool {
	return p.Content == nil && p.Proxied == nil && p.TTL == nil
}

// RecordPatcher is implemented by providers that can change selected fields of
// an existing record without overwriting the rest. Callers fall back to
// UpdateRecord for providers that don't implement it.
type RecordPatcher interface {
	PatchRecord(ctx context.Context, config json.RawMessage, recordID string, patch RecordPatch) error
}

// PatchOrUpdate applies patch through PatchRecord when p supports it, and
// otherwise overwrites the record with full via UpdateRecord.
func PatchOrUpdate(ctx context.Context, p Provider, config json.RawMessage, recordID string, patch RecordPatch, full Record) error {
	if rp, ok := p.(RecordPatcher); ok {
		return rp.PatchRecord(ctx, config, recordID, patch)
	}
	return p.UpdateRecord(ctx, config, recordID, full)
}

// ApexCNAME reports whether the registered provider with the given ID accepts
// a CNAME at the zone apex. Unknown providers report false.
func ApexCNAME(id string) bool {
	p, err := Get(id)
	if err != nil {
		return false
	}
	return p.Info().ApexCNAME
}

// SupportsProxied reports whether the registered provider with the given ID
// can proxy records. Unknown providers report false.
func SupportsProxied(id string) bool {
	p, err := Get(id)
	if err != nil {
		return false
	}
	return p.Info().SupportsProxied
}

// ProxiableType reports whether a record of this type can carry the proxied
// bit. Cloudflare only proxies address and alias records.
func ProxiableType(recordType string) bool {
	switch strings.ToUpper(recordType) {
	case "A", "AAAA", "CNAME":
		return true
	}
	return false
}

// SupportsTXT reports whether the provider can create TXT records, which is the
// prerequisite for DNS-01 ACME challenges (§7). A provider that cannot must fall
// back to HTTP-01 (Caddy) rather than failing silently.
func (i ProviderInfo) SupportsTXT() bool {
	for _, t := range i.RecordTypes {
		if t == "TXT" {
			return true
		}
	}
	return false
}

type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Record struct {
	// ID is the provider's record identifier. Empty on a record being created;
	// populated by GetRecord/ListRecords so a found record can be adopted/updated.
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`    // A, AAAA, CNAME
	Name    string `json:"name"`    // FQDN
	Content string `json:"content"` // IP or CNAME target
	TTL     int    `json:"ttl"`     // 0 = provider default
	Proxied bool   `json:"proxied"` // CF-specific
}
