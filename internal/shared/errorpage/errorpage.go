// Package errorpage holds the error page NurProxy ships and the global error
// page setting: which page a proxy serves instead of its own response when a
// domain's backend cannot be reached.
package errorpage

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// defaultHTML is the page NurProxy ships: self-contained (inline CSS, no
// scripts, no external resources), light and dark via prefers-color-scheme,
// and one neutral text for 502, 503 and 504.
//
//go:embed default.html
var defaultHTML string

// Default returns the shipped error page.
func Default() string { return defaultHTML }

// maintenanceHTML is the standard maintenance page: self-contained like
// defaultHTML, with a text for planned work instead of an outage.
//
//go:embed maintenance.html
var maintenanceHTML string

// DefaultMaintenance returns the shipped maintenance page, which a domain in
// maintenance shows unless it has its own.
func DefaultMaintenance() string { return maintenanceHTML }

// DefaultMaintenancePage is DefaultMaintenance as a pushed page.
func DefaultMaintenancePage() proxymodel.ErrorPage {
	return proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(maintenanceHTML), HTML: maintenanceHTML}
}

// SettingKey is the settings row holding the global error page as JSON.
const SettingKey = "error_page"

// Mode selects which HTML the global error page serves.
type Mode string

const (
	// ModeBuiltin serves the page NurProxy ships (Default).
	ModeBuiltin Mode = "builtin"
	// ModeCustom serves the operator's own HTML.
	ModeCustom Mode = "custom"
)

// Setting is the global error page. When Enabled, every domain on an agent
// that can serve error pages gets it for the 502, 503 and 504 its proxy
// answers itself. HTML is kept while Mode is builtin, so switching back to
// custom restores the operator's page.
type Setting struct {
	Enabled bool   `json:"enabled"`
	Mode    Mode   `json:"mode"`
	HTML    string `json:"html,omitempty"`
}

// Parse reads a stored setting. An empty value is the default: off, builtin.
func Parse(raw string) (Setting, error) {
	if strings.TrimSpace(raw) == "" {
		return Setting{Mode: ModeBuiltin}, nil
	}
	var s Setting
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Setting{}, fmt.Errorf("error page setting is not valid JSON: %w", err)
	}
	if dec.More() {
		return Setting{}, fmt.Errorf("error page setting has trailing data")
	}
	if s.Mode == "" {
		s.Mode = ModeBuiltin
	}
	return s, s.Validate()
}

// Validate checks the mode and, for custom HTML, its size and encoding.
func (s Setting) Validate() error {
	switch s.Mode {
	case ModeBuiltin, ModeCustom:
	default:
		return fmt.Errorf("error page mode must be %q or %q", ModeBuiltin, ModeCustom)
	}
	if len(s.HTML) > proxymodel.MaxErrorPageBytes {
		return fmt.Errorf("error page HTML is larger than %d KiB", proxymodel.MaxErrorPageBytes>>10)
	}
	if !utf8.ValidString(s.HTML) {
		return fmt.Errorf("error page HTML is not valid UTF-8")
	}
	if s.Mode == ModeCustom && strings.TrimSpace(s.HTML) == "" {
		return fmt.Errorf("custom error page HTML is empty")
	}
	return nil
}

// Page returns the page agents serve, or nil when the setting is off.
func (s Setting) Page() *proxymodel.ErrorPage {
	if !s.Enabled {
		return nil
	}
	html := defaultHTML
	if s.Mode == ModeCustom {
		html = s.HTML
	}
	return &proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
}

// Encode returns the setting as stored.
func (s Setting) Encode() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(s)
	return string(b), err
}
