package errorpage

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestDefaultPageIsSelfContained(t *testing.T) {
	html := Default()
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	if err := page.Validate(); err != nil {
		t.Fatalf("default page fails validation: %v", err)
	}
	lower := strings.ToLower(html)
	for _, banned := range []string{"<script", "http://", "https://", "src=", "@import", "url(", "<link", "{env.", "{file.", "{http."} {
		if strings.Contains(lower, banned) {
			t.Errorf("default page contains %q; it must be static and self-contained", banned)
		}
	}
	for _, want := range []string{"prefers-color-scheme: dark", `charset="utf-8"`, "noindex"} {
		if !strings.Contains(html, want) {
			t.Errorf("default page lacks %q", want)
		}
	}
	for _, code := range []string{"502", "503", "504"} {
		if strings.Contains(html, code) {
			t.Errorf("default page names status %s; it serves all three with one neutral text", code)
		}
	}
}

func TestDefaultMaintenancePageIsSelfContained(t *testing.T) {
	page := DefaultMaintenancePage()
	if err := page.Validate(); err != nil {
		t.Fatalf("maintenance page fails validation: %v", err)
	}
	if page.Digest == proxymodel.ErrorPageDigest(Default()) {
		t.Fatal("maintenance page is the error page")
	}
	lower := strings.ToLower(page.HTML)
	for _, banned := range []string{"<script", "http://", "https://", "src=", "@import", "url(", "<link", "{env.", "{file.", "{http.", "{{"} {
		if strings.Contains(lower, banned) {
			t.Errorf("maintenance page contains %q; it must be static and self-contained", banned)
		}
	}
	for _, want := range []string{"prefers-color-scheme: dark", `charset="utf-8"`, "noindex", "maintenance"} {
		if !strings.Contains(page.HTML, want) {
			t.Errorf("maintenance page lacks %q", want)
		}
	}
}

func TestParse(t *testing.T) {
	big := strings.Repeat("a", proxymodel.MaxErrorPageBytes+1)
	tests := []struct {
		name    string
		raw     string
		want    Setting
		wantErr bool
	}{
		{name: "empty is off builtin", raw: "", want: Setting{Mode: ModeBuiltin}},
		{name: "enabled builtin", raw: `{"enabled":true,"mode":"builtin"}`, want: Setting{Enabled: true, Mode: ModeBuiltin}},
		{name: "missing mode is builtin", raw: `{"enabled":true}`, want: Setting{Enabled: true, Mode: ModeBuiltin}},
		{name: "custom", raw: `{"enabled":true,"mode":"custom","html":"<p>x</p>"}`, want: Setting{Enabled: true, Mode: ModeCustom, HTML: "<p>x</p>"}},
		{name: "builtin keeps custom html", raw: `{"enabled":true,"mode":"builtin","html":"<p>x</p>"}`, want: Setting{Enabled: true, Mode: ModeBuiltin, HTML: "<p>x</p>"}},
		{name: "unknown mode", raw: `{"enabled":true,"mode":"template"}`, wantErr: true},
		{name: "unknown field", raw: `{"enabled":true,"placeholders":true}`, wantErr: true},
		{name: "custom empty", raw: `{"enabled":true,"mode":"custom","html":"  "}`, wantErr: true},
		{name: "too large", raw: `{"enabled":true,"mode":"custom","html":"` + big + `"}`, wantErr: true},
		{name: "not json", raw: `on`, wantErr: true},
		{name: "trailing data", raw: `{"enabled":true} {}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Parse() err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("Parse() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestSettingPage(t *testing.T) {
	if p := (Setting{Mode: ModeCustom, HTML: "<p>x</p>"}).Page(); p != nil {
		t.Fatalf("disabled setting returned page %+v", p)
	}
	builtin := Setting{Enabled: true, Mode: ModeBuiltin, HTML: "<p>ignored</p>"}.Page()
	if builtin == nil || builtin.HTML != Default() || builtin.Validate() != nil {
		t.Fatalf("builtin page = %+v", builtin)
	}
	custom := Setting{Enabled: true, Mode: ModeCustom, HTML: "{env.HOME} $host ${X}"}.Page()
	if custom == nil || custom.HTML != "{env.HOME} $host ${X}" || custom.Validate() != nil {
		t.Fatalf("custom page = %+v", custom)
	}
}

func TestInvalidUTF8(t *testing.T) {
	if err := (Setting{Mode: ModeCustom, HTML: "\xff\xfe"}).Validate(); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}
