package stream

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	nginxproxy "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestManagedAckReportsWithheldRouteAlone: a raw route the helper held back
// fails with the helper's reason while the applied route stays clean. An
// artifact missing without that note still fails the whole report.
func TestManagedAckReportsWithheldRouteAlone(t *testing.T) {
	live := proxy.StampManagedArtifact("server { listen 80; }\n")
	backend := &managedLiveFileBackend{dir: t.TempDir()}
	client := New("http://unused", "agent-1", "token", backend, health.New())
	set := proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{
		{ArtifactID: "dom-1", Backend: "nginx", Route: proxymodel.Route{Host: "raw.example.test", Raw: proxymodel.RawConfig{Backend: "nginx", Content: "x"}}},
		{ArtifactID: "dom-2", Backend: "nginx", Route: proxymodel.Route{Host: "ok.example.test"}},
	}}
	attested := []helperprotocol.ManagedArtifactReceipt{{
		ArtifactID: "dom-2", Backend: "nginx", TargetKind: "file", TargetPath: filepath.Join(backend.dir, nginxproxy.ManagedFileName("ok.example.test")),
		Content: live, Checksum: checksum(live), Enabled: true,
	}}

	note := helperprotocol.ManagedWithheldRoutes([]helperprotocol.WithheldRoute{{ArtifactID: "dom-1", Reason: "error_page is not allowed"}})
	reports, managed := client.managedAckReportsFromReceipt(set, attested, "applied"+note)
	if len(reports) != 2 || !strings.Contains(reports[0].Error, "error_page is not allowed") || reports[1].Error != "" || reports[1].Content != live {
		t.Fatalf("reports = %#v", reports)
	}
	if _, ok := managed["dom-1"]; ok || len(managed) != 1 {
		t.Fatalf("managed state = %#v", managed)
	}

	reports, _ = client.managedAckReportsFromReceipt(set, attested, "applied")
	if reports[0].Error == "" || reports[1].Error == "" {
		t.Fatalf("incomplete receipt without a note was accepted: %#v", reports)
	}
}

func TestManagedWithheldMessageNamesWhatTheHostServes(t *testing.T) {
	const previous, none = "keeps its previous one", "no config file for this domain"
	for _, tt := range []struct {
		name          string
		route         helperprotocol.WithheldRoute
		known         bool
		want, without []string
	}{
		{"live file", helperprotocol.WithheldRoute{Reason: "refused"}, true, []string{previous, "refused"}, []string{none}},
		{"no file", helperprotocol.WithheldRoute{Reason: "refused", NoFile: true}, true, []string{none, "refused"}, []string{previous}},
		{"details cut", helperprotocol.WithheldRoute{}, false, []string{"was not applied"}, []string{previous, none}},
	} {
		message := managedWithheldMessage(tt.route, tt.known)
		for _, want := range tt.want {
			if !strings.Contains(message, want) {
				t.Errorf("%s: message %q lacks %q", tt.name, message, want)
			}
		}
		for _, without := range tt.without {
			if strings.Contains(message, without) {
				t.Errorf("%s: message %q claims %q", tt.name, message, without)
			}
		}
	}
}

// managedApacheBackend is an Apache agent whose files the root helper owns.
type managedApacheBackend struct{ managedLiveFileBackend }

func (b *managedApacheBackend) Info() proxy.Info {
	return proxy.Info{Kind: proxy.KindApache, ConfigDir: b.dir}
}

// TestManagedAckAcceptsKeptWildcardFile: the helper keeps an unchanged raw
// wildcard config under the file name from before the rename. Only a raw route
// may be attested there.
func TestManagedAckAcceptsKeptWildcardFile(t *testing.T) {
	const content = "<VirtualHost *:80>\n</VirtualHost>\n"
	backend := &managedApacheBackend{managedLiveFileBackend{dir: t.TempDir()}}
	client := New("http://unused", "agent-1", "token", backend, health.New())
	attested := []helperprotocol.ManagedArtifactReceipt{{
		ArtifactID: "dom-1", Backend: "apache", TargetKind: "file", TargetPath: filepath.Join(backend.dir, "nurproxy-_wildcard.example.test.conf"),
		Content: content, Checksum: checksum(content), Enabled: true,
	}}
	for _, raw := range []bool{true, false} {
		route := proxymodel.Route{Host: "*.example.test"}
		if raw {
			route.Raw = proxymodel.RawConfig{Backend: "apache", Content: content}
		}
		set := proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{{ArtifactID: "dom-1", Backend: "apache", Route: route}}}
		reports, managed := client.managedAckReportsFromReceipt(set, attested, "applied")
		if ok := reports[0].Error == ""; ok != raw {
			t.Fatalf("raw=%v: report = %#v", raw, reports[0])
		}
		if raw && managed["dom-1"].targetPath != attested[0].TargetPath {
			t.Fatalf("managed state = %#v", managed)
		}
	}
}
