package apachegen

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestRenderClientIPWithoutRemoteIP(t *testing.T) {
	r := baseRoute()
	r.ClientIP = &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}
	loaded, err := Render(Input{Route: r})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Warnings) != 0 {
		t.Fatalf("warnings with mod_remoteip loaded: %v", loaded.Warnings)
	}
	missing, err := Render(Input{Route: r, RemoteIPMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	if missing.VHost != loaded.VHost {
		t.Fatal("a missing mod_remoteip changes the vhost; it should only warn")
	}
	if len(missing.Warnings) != 1 || missing.Warnings[0].Option != "client_ip" {
		t.Fatalf("warnings = %v", missing.Warnings)
	}
	plain, err := Render(Input{Route: baseRoute(), RemoteIPMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Warnings) != 0 || strings.Contains(plain.VHost, "RemoteIP") {
		t.Fatalf("route without ClientIP: warnings %v\n%s", plain.Warnings, plain.VHost)
	}
}
