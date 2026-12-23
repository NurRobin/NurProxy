package main

import "testing"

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
