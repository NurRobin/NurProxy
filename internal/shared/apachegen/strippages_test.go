package apachegen

import "testing"

// TestStripPages: removing the page parts gives exactly what the same route
// renders without an error page and maintenance.
func TestStripPages(t *testing.T) {
	render := func(in Input) string {
		res, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		return "# nurproxy-managed:v1\n" + res.VHost
	}
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			plain := tc.input
			plain.Route.ErrorPage, plain.Route.Maintenance = nil, nil
			if got, want := StripPages(render(tc.input)), render(plain); got != want {
				t.Errorf("--- got ---\n%s\n--- want ---\n%s", got, want)
			}
		})
	}
}

func TestStripPagesKeepsForeignText(t *testing.T) {
	const vhost = "<VirtualHost *:80>\n    ErrorDocument 404 /missing.html\n    Alias /missing.html /srv/missing.html\n    RewriteEngine On\n    RewriteCond %{HTTP_HOST} ^www\n    RewriteRule ^ - [R=404]\n</VirtualHost>\n"
	if got := StripPages(vhost); got != vhost {
		t.Errorf("StripPages changed an operator's config:\n%s", got)
	}
}
