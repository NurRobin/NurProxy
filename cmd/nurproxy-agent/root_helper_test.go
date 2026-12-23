package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

// TestRefreshRootHelperBuildIDsCoversEveryInstance: an upgrade replaces the
// one binary all instances run, so every helper is re-pinned, not only the
// default instance's; one failure does not stop the others. A broken named
// instance is a warning, never the error: postinstall (set -e) and the
// self-update rollback act on the error and must not trip over it.
func TestRefreshRootHelperBuildIDsCoversEveryInstance(t *testing.T) {
	var calls []string
	refresh := func(name, buildID string) (bool, error) {
		if buildID != "v2" {
			t.Fatalf("buildID = %q", buildID)
		}
		calls = append(calls, name)
		if name == "broken" {
			return false, errors.New("untrusted")
		}
		return name != "current", nil
	}
	list := func() ([]string, error) { return []string{"edge2", "current", "broken"}, nil }
	refreshed, warnings, err := refreshRootHelperBuildIDs("v2", list, refresh)
	if !reflect.DeepEqual(calls, []string{"default", "edge2", "current", "broken"}) {
		t.Fatalf("refreshed instances = %v", calls)
	}
	if !reflect.DeepEqual(refreshed, []string{"default", "edge2"}) {
		t.Fatalf("changed = %v", refreshed)
	}
	if err != nil {
		t.Fatalf("err = %v, want nil: only the default instance's failure is fatal", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "broken") {
		t.Fatalf("warnings = %v, want the broken instance named", warnings)
	}
}

// TestRefreshRootHelperBuildIDsDefaultFailureIsFatal: the default helper is
// the one the error reports; named instances are still re-pinned, and a failed
// listing of them is only a warning.
func TestRefreshRootHelperBuildIDsDefaultFailureIsFatal(t *testing.T) {
	var calls []string
	refresh := func(name, _ string) (bool, error) {
		calls = append(calls, name)
		if name == "default" {
			return false, errors.New("untrusted")
		}
		return true, nil
	}
	refreshed, warnings, err := refreshRootHelperBuildIDs("v2", func() ([]string, error) { return []string{"edge2"}, nil }, refresh)
	if err == nil || !strings.Contains(err.Error(), "default") {
		t.Fatalf("err = %v, want the default instance's failure", err)
	}
	if len(warnings) != 0 || !reflect.DeepEqual(refreshed, []string{"edge2"}) || !reflect.DeepEqual(calls, []string{"default", "edge2"}) {
		t.Fatalf("refreshed = %v, warnings = %v, calls = %v", refreshed, warnings, calls)
	}

	refresh = func(string, string) (bool, error) { return false, nil }
	_, warnings, err = refreshRootHelperBuildIDs("v2", func() ([]string, error) { return nil, errors.New("eacces") }, refresh)
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "list helper instances") {
		t.Fatalf("listing failure: err = %v, warnings = %v", err, warnings)
	}
}

func TestConfiguredHelperInstancesListsValidDirectories(t *testing.T) {
	if helperInstancesDir != "/etc/nurproxy-agent/instances" {
		t.Fatalf("helperInstancesDir = %s", helperInstancesDir)
	}
	dir := t.TempDir()
	old := helperInstancesDir
	helperInstancesDir = dir
	t.Cleanup(func() { helperInstancesDir = old })
	for _, sub := range []string{"edge2", "work", "Bad", "default", "helper"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "edge2"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	names, err := configuredHelperInstances()
	if err != nil || !reflect.DeepEqual(names, []string{"edge2", "work"}) {
		t.Fatalf("instances = %v, %v", names, err)
	}
	helperInstancesDir = filepath.Join(dir, "missing")
	if names, err := configuredHelperInstances(); err != nil || names != nil {
		t.Fatalf("missing dir: %v, %v", names, err)
	}
}
