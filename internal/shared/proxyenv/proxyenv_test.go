package proxyenv

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestStrip(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"HTTPS_PROXY=http://proxy.example.test:3128",
		"https_proxy=http://proxy.example.test:3128",
		"HTTP_PROXY=http://proxy.example.test:3128",
		"http_proxy=http://proxy.example.test:3128",
		"NO_PROXY=localhost",
		"no_proxy=localhost",
		"ALL_PROXY=socks5://proxy.example.test:1080",
		"all_proxy=socks5://proxy.example.test:1080",
		"NP_PROXY_MODE=builtin",
		"HOME=/var/lib/nurproxy",
	}
	want := []string{"PATH=/usr/bin", "NP_PROXY_MODE=builtin", "HOME=/var/lib/nurproxy"}
	if got := Strip(in); !slices.Equal(got, want) {
		t.Errorf("Strip = %v, want %v", got, want)
	}
}

// TestDirectClientIgnoresProxy checks the client's transport selects no proxy
// for a public target even when HTTPS_PROXY names one. (A loopback round trip
// would prove nothing: Go never proxies loopback targets.)
func TestDirectClientIgnoresProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example.test:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.example.test:3128")

	client := DirectClient(time.Second)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", client.Transport)
	}
	if tr.Proxy != nil {
		target, _ := url.Parse("https://api.ipify.org")
		if p, _ := tr.Proxy(&http.Request{URL: target}); p != nil {
			t.Fatalf("DirectClient picks proxy %s for %s", p, target)
		}
	}

}

func TestPresent(t *testing.T) {
	in := []string{"PATH=/usr/bin", "https_proxy=http://u:pw@proxy.example.test:3128", "NO_PROXY=localhost", "NP_PROXY_MODE=builtin"}
	if got, want := Present(in), []string{"https_proxy", "NO_PROXY"}; !slices.Equal(got, want) {
		t.Errorf("Present = %v, want %v", got, want)
	}
	if got := Present([]string{"PATH=/usr/bin"}); got != nil {
		t.Errorf("Present without proxy vars = %v, want nil", got)
	}
}
