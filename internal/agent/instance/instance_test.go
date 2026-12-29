package instance

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	for _, ok := range []string{"", "default", "dwl", "a", "edge-2", strings.Repeat("a", 32)} {
		if err := Validate(ok); err != nil {
			t.Errorf("Validate(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"DWL", "-dwl", "dwl-", "dwl_2", "../x", "a/b", "a b", "a.b", strings.Repeat("a", 33), "dwl@x", "helper", "locks"} {
		if err := Validate(bad); err == nil {
			t.Errorf("Validate(%q) accepted", bad)
		}
	}
}

// The default instance must keep exactly the paths existing installations
// and the packaged units use.
func TestDefaultPathsUnchanged(t *testing.T) {
	want := Paths{
		AgentUnit:         "nurproxy-agent.service",
		HelperSocketUnit:  "nurproxy-agent-helper.socket",
		HelperServiceUnit: "nurproxy-agent-helper.service",
		EnvFile:           "/etc/nurproxy-agent/agent.env",
		Root:              "/var/lib/nurproxy-agent",
		DataDir:           "/var/lib/nurproxy-agent/state",
		HelperStoreDir:    "/var/lib/nurproxy-agent/helper",
		HelperStagingDir:  "/var/lib/nurproxy-agent/helper-staging",
		CertDir:           "/var/lib/nurproxy-agent/certs",
		HelperSocket:      "/run/nurproxy-agent-helper/helper.sock",
		HelperConfig:      "/etc/nurproxy-agent/root-helper.json",
	}
	for _, name := range []string{"", Default} {
		if got := For(name); got != want {
			t.Errorf("For(%q) = %+v\nwant %+v", name, got, want)
		}
	}
}

func TestNamedInstancePathsAreSeparate(t *testing.T) {
	def, dwl, other := For(""), For("dwl"), For("other")
	if dwl.AgentUnit != "nurproxy-agent@dwl.service" || dwl.HelperSocket != "/run/nurproxy-agent-helper/dwl.sock" ||
		dwl.DataDir != "/var/lib/nurproxy-agent/instances/dwl/state" || dwl.NginxIncludeDir != "/etc/nginx/nurproxy-dwl/conf.d" ||
		dwl.ApacheIncludeDir != "/etc/apache2/nurproxy-dwl" || dwl.ApacheIncludeDirRHEL != "/etc/httpd/nurproxy-dwl/conf.d" {
		t.Fatalf("dwl paths: %+v", dwl)
	}
	for _, p := range []Paths{def, other} {
		for _, pair := range [][2]string{
			{dwl.DataDir, p.DataDir}, {dwl.HelperStoreDir, p.HelperStoreDir}, {dwl.HelperStagingDir, p.HelperStagingDir},
			{dwl.CertDir, p.CertDir}, {dwl.HelperSocket, p.HelperSocket}, {dwl.HelperConfig, p.HelperConfig}, {dwl.EnvFile, p.EnvFile},
			{dwl.NginxIncludeDir, p.NginxIncludeDir}, {dwl.ApacheIncludeDir, p.ApacheIncludeDir}, {dwl.ApacheIncludeDirRHEL, p.ApacheIncludeDirRHEL},
		} {
			if pair[1] == "" {
				continue // the default instance has no include dir of its own
			}
			if pair[0] == pair[1] || strings.HasPrefix(pair[1], pair[0]+"/") || strings.HasPrefix(pair[0], pair[1]+"/") {
				t.Errorf("instance paths overlap: %s and %s", pair[0], pair[1])
			}
		}
	}
}

// No valid name may map any path onto the default instance's or overlap
// with it: For(name) is compared field by field against For(""). "helper"
// used to pass, and its helper socket was the default's helper.sock.
func TestNoNameCollidesWithDefault(t *testing.T) {
	def := reflect.ValueOf(For(""))
	defPaths := map[string]string{}
	for i := 0; i < def.NumField(); i++ {
		if v := def.Field(i).String(); v != "" {
			defPaths[def.Type().Field(i).Name] = v
		}
	}
	for _, name := range []string{"helper", "state", "certs", "instances", "agent", "root-helper", "nurproxy-agent", "dwl", "a", "default-2"} {
		if Validate(name) != nil {
			continue
		}
		got := reflect.ValueOf(For(name))
		for i := 0; i < got.NumField(); i++ {
			field, v := got.Type().Field(i).Name, got.Field(i).String()
			if v == "" {
				t.Errorf("For(%q).%s is empty", name, field)
				continue
			}
			for defField, dv := range defPaths {
				if v == dv {
					t.Errorf("For(%q).%s = %s, same as the default instance's %s", name, field, v, defField)
				}
			}
		}
	}
}

func TestApacheInclude(t *testing.T) {
	p := For("dwl")
	if got := p.ApacheInclude("/etc/apache2"); got != "/etc/apache2/nurproxy-dwl" {
		t.Errorf("Debian: %s", got)
	}
	if got := p.ApacheInclude("/etc/httpd/"); got != "/etc/httpd/nurproxy-dwl/conf.d" {
		t.Errorf("RHEL: %s", got)
	}
	if got := For("").ApacheInclude("/etc/apache2"); got != "" {
		t.Errorf("default instance: %q", got)
	}
}

func TestForPanicsOnBadName(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("For(\"../x\") did not panic")
		}
	}()
	For("../x")
}
