package provider

import "testing"

func TestClampTTL(t *testing.T) {
	tests := []struct {
		name   string
		minTTL int
		ttl    int
		want   int
	}{
		{"no floor", 0, 60, 60},
		{"default stays default", 3600, 0, 0},
		{"raised to floor", 3600, 60, 3600},
		{"above floor kept", 30, 60, 60},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := (ProviderInfo{MinTTL: tc.minTTL}).ClampTTL(tc.ttl); got != tc.want {
				t.Errorf("ClampTTL(%d) with MinTTL %d = %d, want %d", tc.ttl, tc.minTTL, got, tc.want)
			}
		})
	}
}

func TestRecordPatchEmpty(t *testing.T) {
	ttl := 60
	if !(RecordPatch{}).Empty() {
		t.Error("zero patch is not empty")
	}
	if (RecordPatch{TTL: &ttl}).Empty() {
		t.Error("TTL-only patch counts as empty")
	}
}
