package proxymodel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestErrorPage_Validate(t *testing.T) {
	page := func(html string) ErrorPage { return ErrorPage{Digest: ErrorPageDigest(html), HTML: html} }
	tests := []struct {
		name    string
		page    ErrorPage
		wantErr string
	}{
		{"valid", page("<p>down</p>"), ""},
		{"config syntax is plain content", page(`<p>{env.HOME} {file./etc/hostname} $host ${HOME} "; } %{REQUEST_URI}</p>`), ""},
		{"exactly the limit", page(strings.Repeat("a", MaxErrorPageBytes)), ""},
		{"over the limit", page(strings.Repeat("a", MaxErrorPageBytes+1)), "larger than"},
		{"empty", page(""), "empty"},
		{"blank", page(" \n\t"), "empty"},
		{"invalid UTF-8", page("<p>\xff\xfe</p>"), "UTF-8"},
		{"digest mismatch", ErrorPage{Digest: ErrorPageDigest("<p>a</p>"), HTML: "<p>b</p>"}, "does not match"},
		{"uppercase digest", ErrorPage{Digest: strings.ToUpper(ErrorPageDigest("<p>a</p>")), HTML: "<p>a</p>"}, "lowercase hex"},
		{"short digest", ErrorPage{Digest: "abc", HTML: "<p>a</p>"}, "lowercase hex"},
		{"digest with config syntax", ErrorPage{Digest: `"; } location / {` + strings.Repeat("a", 45), HTML: "<p>a</p>"}, "lowercase hex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.page.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestIntentSet_Validate_errorPages(t *testing.T) {
	html := "<p>down</p>"
	ref := &ErrorPageRef{Digest: ErrorPageDigest(html)}
	intent := func(host string, ref *ErrorPageRef) RouteIntent {
		r := validStructured()
		r.Host = host
		r.ErrorPage = ref
		return RouteIntent{ArtifactID: "dom-" + host, Backend: "caddy", Route: r}
	}
	var big []ErrorPage
	for i := 0; MaxErrorPagesBytes/MaxErrorPageBytes >= i; i++ {
		h := fmt.Sprintf("%d", i) + strings.Repeat("a", MaxErrorPageBytes-len(fmt.Sprintf("%d", i)))
		big = append(big, ErrorPage{Digest: ErrorPageDigest(h), HTML: h})
	}
	tests := []struct {
		name    string
		set     IntentSet
		wantErr string
	}{
		{"no pages", IntentSet{Intents: []RouteIntent{intent("a.example.com", nil)}}, ""},
		{"shared page", IntentSet{
			Intents:    []RouteIntent{intent("a.example.com", ref), intent("b.example.com", ref)},
			ErrorPages: []ErrorPage{{Digest: ref.Digest, HTML: html}},
		}, ""},
		{"unreferenced page", IntentSet{ErrorPages: []ErrorPage{{Digest: ref.Digest, HTML: html}}}, ""},
		{"missing page", IntentSet{Intents: []RouteIntent{intent("a.example.com", ref)}}, "does not carry"},
		{"bad reference", IntentSet{
			Intents:    []RouteIntent{intent("a.example.com", &ErrorPageRef{Digest: "../../etc/passwd"})},
			ErrorPages: []ErrorPage{{Digest: ref.Digest, HTML: html}},
		}, "lowercase hex"},
		{"duplicate page", IntentSet{ErrorPages: []ErrorPage{{Digest: ref.Digest, HTML: html}, {Digest: ref.Digest, HTML: html}}}, "twice"},
		{"bad page", IntentSet{ErrorPages: []ErrorPage{{Digest: ref.Digest, HTML: html + " "}}}, "does not match"},
		{"push over the total limit", IntentSet{ErrorPages: big}, "in total"},
		{"push at the total limit", IntentSet{ErrorPages: big[:MaxErrorPagesBytes/MaxErrorPageBytes]}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.set.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateErrorPagePath(t *testing.T) {
	tests := []struct {
		path string
		ok   bool
	}{
		{"/var/lib/nurproxy-agent/errorpages/errorpage-app.example.com.html", true},
		{"/etc/nginx/nurproxy-auth/errorpage-_wildcard.example.com.html", true},
		{"", false},
		{"errorpage.html", false},
		{"./errorpage.html", false},
		{"/etc/nginx/../shadow.html", false},
		{"/etc/nginx//errorpage.html", false},
		{"/etc/nginx/errorpage.html/", false},
		{"/etc/nginx/errorpage.htm", false},
		{"/etc/nginx/.html", false},
		{"/etc/nginx/.hidden.html", false},
		{"/etc/nginx/error page.html", false},
		{"/etc/nginx/x.html; include /etc/passwd", false},
		{"/etc/nginx/x.html;", false},
		{"/etc/nginx/x.html }", false},
		{"/etc/nginx/{env.HOME}.html", false},
		{"/etc/nginx/{file./etc/hostname}.html", false},
		{"/etc/nginx/$host.html", false},
		{"/etc/apache2/${HOME}.html", false},
		{"/etc/apache2/%{REQUEST_URI}.html", false},
		{`/etc/nginx/"x".html`, false},
		{"/etc/nginx/'x'.html", false},
		{"/etc/nginx/x#.html", false},
		{`/etc/nginx/x\.html`, false},
		{"/etc/nginx/x\n.html", false},
		{"/etc/nginx/x\x00.html", false},
		{"/etc/apache2/x>.html", false},
		{"/etc/nginx/ä.html", false},
		{"/" + strings.Repeat("a", maxErrorPagePathBytes) + ".html", false},
	}
	for _, tt := range tests {
		if err := ValidateErrorPagePath(tt.path); (err == nil) != tt.ok {
			t.Errorf("ValidateErrorPagePath(%q) = %v, want ok %v", tt.path, err, tt.ok)
		}
	}
}

func TestRoute_ValidateOptions_errorPage(t *testing.T) {
	good := &ErrorPageRef{Digest: ErrorPageDigest("<p>down</p>")}
	reserved := []PathRoute{{Match: PathMatchPrefix, Path: ErrorPageURI, Upstream: Upstream{Addr: "10.0.0.5", Port: 80}}}
	tests := []struct {
		name    string
		mutate  func(*Route)
		wantErr bool
	}{
		{"no error page", func(r *Route) {}, false},
		{"error page", func(r *Route) { r.ErrorPage = good }, false},
		{"bad digest", func(r *Route) { r.ErrorPage = &ErrorPageRef{Digest: `x"; }`} }, true},
		{"empty digest", func(r *Route) { r.ErrorPage = &ErrorPageRef{} }, true},
		{"path route on the page URI", func(r *Route) { r.ErrorPage = good; r.PathRoutes = reserved }, true},
		{"page URI free without an error page", func(r *Route) { r.PathRoutes = reserved }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := validStructured()
			tt.mutate(&r)
			if err := r.Validate(); (err != nil) != tt.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestErrorPage_jsonOmittedWhenUnset pins that a route and an intent set
// without an error page serialize exactly as before the fields existed, so
// the helper intent digest of existing routes does not move and an older
// helper, which decodes strictly, keeps accepting the push.
func TestErrorPage_jsonOmittedWhenUnset(t *testing.T) {
	route, err := json.Marshal(validStructured())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(route), "ErrorPage") {
		t.Fatalf("route without error page serializes the field: %s", route)
	}
	set, err := json.Marshal(IntentSet{Intents: []RouteIntent{{ArtifactID: "dom-1", Backend: "caddy", Route: validStructured()}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(set), "error_page") || strings.Contains(string(set), "ErrorPage") {
		t.Fatalf("intent set without error pages serializes them: %s", set)
	}

	r := validStructured()
	r.ErrorPage = &ErrorPageRef{Digest: ErrorPageDigest("<p>down</p>")}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Route
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.ErrorPage == nil || back.ErrorPage.Digest != r.ErrorPage.Digest {
		t.Fatalf("error page reference did not round-trip: %s", data)
	}
}
