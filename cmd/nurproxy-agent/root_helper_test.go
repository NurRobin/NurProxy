package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/helper"
)

func TestValidateRootHelperInvocation(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"no arguments serve the default instance", nil, "default"},
		{"named instance", []string{"--instance", "dwl"}, "dwl"},
		{"explicit default", []string{"--instance", "default"}, "default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := validateRootHelperInvocation(test.args, 0)
			if err != nil || got != test.want {
				t.Fatalf("validateRootHelperInvocation(%q) = %q, %v; want %q", test.args, got, err, test.want)
			}
		})
	}
	for _, test := range []struct {
		name string
		args []string
		uid  int
	}{
		{"caller-selected config", []string{"--config", "/tmp/untrusted"}, 0},
		{"non-root", nil, 1000},
		{"named non-root", []string{"--instance", "dwl"}, 1000},
		{"missing name", []string{"--instance"}, 0},
		{"empty name", []string{"--instance", ""}, 0},
		{"invalid name", []string{"--instance", "../etc"}, 0},
		{"reserved name", []string{"--instance", "helper"}, 0},
		{"equals form", []string{"--instance=dwl"}, 0},
		{"extra argument", []string{"--instance", "dwl", "--config", "/tmp/untrusted"}, 0},
		{"bare name", []string{"dwl"}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if name, err := validateRootHelperInvocation(test.args, test.uid); err == nil {
				t.Fatalf("root helper accepted %q as uid %d (instance %q)", test.args, test.uid, name)
			}
		})
	}
}

func TestValidateHelperRefreshInvocation(t *testing.T) {
	if err := validateHelperRefreshInvocation(nil, 0, "dev-build"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args  []string
		uid   int
		build string
	}{{[]string{"--config", "/tmp/other"}, 0, "dev-build"}, {nil, 1000, "dev-build"}, {nil, 0, ""}} {
		if err := validateHelperRefreshInvocation(test.args, test.uid, test.build); err == nil {
			t.Fatalf("unsafe helper refresh accepted: %+v", test)
		}
	}
}

func TestRunHelperRefreshBuildReportsEveryInstance(t *testing.T) {
	failure := errors.New("instance gamma: root configuration is not trusted")
	refresh := func(buildID string) ([]helper.RootConfigRefresh, error) {
		if buildID != "dev-new" {
			t.Fatalf("refresh got build %q", buildID)
		}
		return []helper.RootConfigRefresh{
			{Instance: "default", Changed: true},
			{Instance: "alpha", Changed: true},
			{Instance: "gamma", Err: failure},
			{Instance: "zeta", Skipped: "symlink"},
			{Instance: "beta"},
		}, failure
	}
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	err := runHelperRefreshBuild(refresh, "dev-new", logf)
	if !errors.Is(err, failure) {
		t.Fatalf("refresh error = %v, want the instance failure so the exit code is non-zero", err)
	}
	log := strings.Join(lines, "\n")
	for _, want := range []string{"instance default", "instance alpha", "instance gamma", `"zeta": symlink`} {
		if !strings.Contains(log, want) {
			t.Fatalf("log %q lacks %q", log, want)
		}
	}
	if strings.Contains(log, "beta") {
		t.Fatalf("unchanged instance logged: %q", log)
	}

	lines = nil
	ok := func(string) ([]helper.RootConfigRefresh, error) {
		return []helper.RootConfigRefresh{{Instance: "default"}}, nil
	}
	if err := runHelperRefreshBuild(ok, "dev-new", logf); err != nil || len(lines) != 0 {
		t.Fatalf("clean refresh = %v, log %q", err, lines)
	}
}

// TestSelfUpdateRefreshBuildIDOnlyDefaultIsFatal: a self-update re-pins every
// instance, but only the default helper's failure rolls the update back; a
// broken named instance is logged.
func TestSelfUpdateRefreshBuildIDOnlyDefaultIsFatal(t *testing.T) {
	named := errors.New("instance gamma: root configuration is not trusted")
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	refresh := func(buildID string) ([]helper.RootConfigRefresh, error) {
		if buildID != "v2" {
			t.Fatalf("refresh got build %q", buildID)
		}
		return []helper.RootConfigRefresh{
			{Instance: "default", Changed: true},
			{Instance: "gamma", Err: named},
		}, named
	}
	if err := selfUpdateRefreshBuildID(refresh, "v2", logf); err != nil {
		t.Fatalf("named failure = %v, want nil", err)
	}
	if log := strings.Join(lines, "\n"); !strings.Contains(log, "instance gamma") || !strings.Contains(log, "instance default") {
		t.Fatalf("log %q lacks the instances", log)
	}

	defFailure := errors.New("instance default: untrusted")
	refresh = func(string) ([]helper.RootConfigRefresh, error) {
		return []helper.RootConfigRefresh{{Instance: "default", Err: defFailure}, {Instance: "edge2", Changed: true}}, defFailure
	}
	if err := selfUpdateRefreshBuildID(refresh, "v2", logf); !errors.Is(err, defFailure) {
		t.Fatalf("default failure = %v, want it returned", err)
	}
}
