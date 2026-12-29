package rrset

import (
	"errors"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   ID
		want ID
	}{
		{"txt with spaces and quotes", ID{"TXT", "_acme-challenge.example.com", `"a b" c|d`}, ID{"TXT", "_acme-challenge.example.com", `"a b" c|d`}},
		{"normalises type and name", ID{"cname", "App.Example.COM.", "edge.example.com."}, ID{"CNAME", "app.example.com", "edge.example.com."}},
		{"empty content", ID{"TXT", "x.example.com", ""}, ID{"TXT", "x.example.com", ""}},
		{"ipv6", ID{"AAAA", "x.example.com", "2001:db8::1"}, ID{"AAAA", "x.example.com", "2001:db8::1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.in.String()
			if !strings.HasPrefix(s, "v1|") {
				t.Fatalf("ID %q lacks the version prefix", s)
			}
			got, err := Parse(s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", s, err)
			}
			if got != tt.want {
				t.Fatalf("Parse(%q) = %+v, want %+v", s, got, tt.want)
			}
		})
	}
}

func TestDistinctValuesGetDistinctIDs(t *testing.T) {
	a := ID{"TXT", "_acme-challenge.example.com", "token-wildcard"}.String()
	b := ID{"TXT", "_acme-challenge.example.com", "token-apex"}.String()
	if a == b {
		t.Fatalf("two TXT values on one name share the ID %q", a)
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{
		"",
		"dryrun-1",
		"v2|TXT|x.example.com|YQ",
		"v1||x.example.com|YQ",
		"v1|TXT||YQ",
		"v1|TXT|x.example.com|!!!",
		"v1|TXT|x.example.com",
	} {
		if _, err := Parse(s); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Parse(%q) error = %v, want ErrInvalidID", s, err)
		}
	}
}
