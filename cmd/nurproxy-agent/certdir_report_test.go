package main

import "testing"

func TestEffectiveCertDir(t *testing.T) {
	own := "/var/lib/nurproxy-agent/state/certs"
	tests := []struct {
		name          string
		mode          string
		helperManaged bool
		want          string
	}{
		{"built-in uses the agent's cert store", "built-in", true, own},
		{"existing without helper uses the agent's cert store", "existing", false, own},
		{"existing through the helper uses the helper's dir", "existing", true, helperCertificateDir},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := effectiveCertDir(tt.mode, tt.helperManaged, own); got != tt.want {
				t.Errorf("effectiveCertDir = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReportedInstance(t *testing.T) {
	for in, want := range map[string]string{"": "", "default": "", "edge2": "edge2"} {
		if got := reportedInstance(in); got != want {
			t.Errorf("reportedInstance(%q) = %q, want %q", in, got, want)
		}
	}
}
