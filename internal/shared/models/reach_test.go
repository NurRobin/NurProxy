package models

import (
	"strings"
	"testing"
)

func TestReachProbeRunValid(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef"
	digest := strings.Repeat("ab", 32)
	good := func() ReachProbeRun {
		return ReachProbeRun{
			Run: tok, Target: "203.0.113.7", Family: "v4",
			Ports: []ReachRunPort{{Port: 80}, {Port: 443}},
			Host:  "app.example.com", Nonce: tok, AnswerSHA256: digest,
			Fingerprints: []string{digest},
		}
	}
	if !good().Valid() {
		t.Fatal("a well-formed run is not valid")
	}
	cases := map[string]func(r *ReachProbeRun){
		"bad run id":           func(r *ReachProbeRun) { r.Run = "x" },
		"bad family":           func(r *ReachProbeRun) { r.Family = "v5" },
		"no target":            func(r *ReachProbeRun) { r.Target = "" },
		"no ports":             func(r *ReachProbeRun) { r.Ports = nil },
		"port 22":              func(r *ReachProbeRun) { r.Ports = []ReachRunPort{{Port: 22}} },
		"duplicate port":       func(r *ReachProbeRun) { r.Ports = []ReachRunPort{{Port: 80}, {Port: 80}} },
		"three ports":          func(r *ReachProbeRun) { r.Ports = []ReachRunPort{{Port: 80}, {Port: 443}, {Port: 80}} },
		"dial port too high":   func(r *ReachProbeRun) { r.Ports = []ReachRunPort{{Port: 80, DialPort: 70000}} },
		"host with path":       func(r *ReachProbeRun) { r.Host = "evil.example/x" },
		"host with port":       func(r *ReachProbeRun) { r.Host = "app.example.com:8080" },
		"host with user":       func(r *ReachProbeRun) { r.Host = "u@app.example.com" },
		"host upper case":      func(r *ReachProbeRun) { r.Host = "App.example.com" },
		"nonce without digest": func(r *ReachProbeRun) { r.AnswerSHA256 = "" },
		"digest not hex":       func(r *ReachProbeRun) { r.AnswerSHA256 = strings.Repeat("zz", 32) },
		"bad fingerprint":      func(r *ReachProbeRun) { r.Fingerprints = []string{"abc"} },
		"too many fingerprints": func(r *ReachProbeRun) {
			r.Fingerprints = []string{digest, digest, digest, digest, digest}
		},
		"unknown simulation": func(r *ReachProbeRun) { r.Simulated = "sideways" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := good()
			mutate(&r)
			if r.Valid() {
				t.Errorf("run with %s is valid", name)
			}
		})
	}
	r := good()
	r.Nonce, r.AnswerSHA256, r.Host = "", "", ""
	if !r.Valid() {
		t.Error("a run without probe route and host is not valid")
	}
}

func TestValidReachCause(t *testing.T) {
	for _, c := range []string{ReachCauseHairpin, ReachCauseHairpinInconclusive, ReachCauseDSLite, "", "made_up"} {
		if ValidReachCause(c) {
			t.Errorf("a prober may not report cause %q", c)
		}
	}
	if !ValidReachCause(ReachCauseRefused) || !ValidReachState(ReachUnknown) || ValidReachState("maybe") {
		t.Error("cause/state check is wrong")
	}
}
