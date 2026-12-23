package main

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/install"
)

func TestInstallOrchestratorServiceEnv(t *testing.T) {
	plain := orchestratorService("/usr/local/bin/nurproxy", "/var/lib/nurproxy", 8080, "root", nil)
	if got, want := install.RenderEnv(plain.Env), "NP_DATA_DIR=/var/lib/nurproxy\nNP_PORT=8080\n"; got != want {
		t.Errorf("env without --proxy = %q, want %q", got, want)
	}

	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	svc := orchestratorService("/usr/local/bin/nurproxy", "/var/lib/nurproxy", 8080, "root", proxyEnv)
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\nNP_DATA_DIR=/var/lib/nurproxy\nNP_PORT=8080\n"
	if got := install.RenderEnv(svc.Env); got != want {
		t.Errorf("env with --proxy = %q, want %q", got, want)
	}
	if install.RenderUnit(svc) != install.RenderUnit(plain) {
		t.Error("--proxy changed the unit itself; it belongs in the EnvironmentFile only")
	}
	if !strings.Contains(install.RenderUnit(svc), "EnvironmentFile=/etc/nurproxy/nurproxy.env\n") {
		t.Errorf("unit does not read the env file:\n%s", install.RenderUnit(svc))
	}
}
