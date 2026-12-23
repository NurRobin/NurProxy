package models

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDomainMaintenanceActive(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	later, earlier := now.Add(time.Minute), now.Add(-time.Minute)
	for _, tc := range []struct {
		name string
		m    DomainMaintenance
		want bool
	}{
		{"off", DomainMaintenance{}, false},
		{"on without end", DomainMaintenance{Enabled: true}, true},
		{"on before the end", DomainMaintenance{Enabled: true, Until: &later}, true},
		{"on at the end", DomainMaintenance{Enabled: true, Until: &now}, false},
		{"on after the end", DomainMaintenance{Enabled: true, Until: &earlier}, false},
	} {
		if got := tc.m.Active(now); got != tc.want {
			t.Errorf("%s: Active = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Changing only the allow list of a running maintenance whose end time just
// passed (the reconciler has not switched it off yet) must not fail on that
// end time; setting an end time in the past must.
func TestMaintenanceUpdateEndTimeCheck(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	past := now.Add(-time.Second)
	cur := DomainMaintenance{Enabled: true, Until: &past}
	allow := []string{"192.0.2.1"}
	if _, _, _, err := (MaintenanceUpdate{Allow: &allow}).Apply(cur, now); err != nil {
		t.Fatalf("allow-only change refused: %v", err)
	}
	on := true
	if _, _, _, err := (MaintenanceUpdate{Enabled: &on}).Apply(DomainMaintenance{Until: &past}, now); err == nil {
		t.Fatal("switching on with an end time in the past accepted")
	}
	next, _, _, err := (MaintenanceUpdate{Until: json.RawMessage(`"2026-12-23T11:00:00.75Z"`)}).Apply(DomainMaintenance{Enabled: true}, now)
	if err != nil || next.Until == nil || next.Until.Nanosecond() != 0 {
		t.Fatalf("end time = %v, %v; want whole seconds", next.Until, err)
	}
}
