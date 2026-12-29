package proxymodel

import "testing"

func TestHostNameSuffix(t *testing.T) {
	for _, host := range []string{"example.com", "a.b.example.com", "APP1.Example.com"} {
		if got := HostNameSuffix(host); got != "" {
			t.Errorf("HostNameSuffix(%q) = %q, want none", host, got)
		}
	}
	seen := map[string]string{}
	for _, host := range []string{"*.example.com", "a-b.example.com", "a_b.example.com", "a--b.example.com"} {
		got := HostNameSuffix(host)
		if len(got) != 16 {
			t.Errorf("HostNameSuffix(%q) = %q, want 16 hex digits", host, got)
		}
		if other, dup := seen[got]; dup {
			t.Errorf("%s and %s share suffix %s", host, other, got)
		}
		seen[got] = host
	}
	if HostNameSuffix("A-b.example.com") != HostNameSuffix("a-b.example.com") {
		t.Error("the case of a host changes its suffix")
	}
}
