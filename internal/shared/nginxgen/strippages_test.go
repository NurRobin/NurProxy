package nginxgen

import (
	"regexp"
	"testing"
)

// limitReqLine is the one line that moves (into the locations) in
// maintenance, so the comparison leaves it out.
var limitReqLine = regexp.MustCompile(`(?m)^ *limit_req zone=.*;\n(\n)?`)

// TestStripPages: removing the page parts gives exactly what the same route
// renders without an error page and maintenance.
func TestStripPages(t *testing.T) {
	const marker = "# nurproxy-managed:v1\n"
	full := func(in Input) string {
		res, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		// Assembled as the agent and the root helper write it.
		if res.HTTPPreamble != "" {
			return marker + res.HTTPPreamble + "\n" + res.Server
		}
		return marker + res.Server
	}
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			plain := tc.input
			plain.Route.ErrorPage, plain.Route.Maintenance = nil, nil
			want := full(plain)
			got := StripPages(full(tc.input))
			if tc.input.Route.Maintenance != nil {
				got, want = limitReqLine.ReplaceAllString(got, ""), limitReqLine.ReplaceAllString(want, "")
			}
			if got != want {
				t.Errorf("--- got ---\n%s\n--- want ---\n%s", got, want)
			}
		})
	}
}

func TestStripPagesKeepsForeignText(t *testing.T) {
	const config = "server {\n    error_page 404 /missing.html;\n\n    location = /missing.html {\n        internal;\n    }\n}\n"
	if got := StripPages(config); got != config {
		t.Errorf("StripPages changed an operator's config:\n%s", got)
	}
}
