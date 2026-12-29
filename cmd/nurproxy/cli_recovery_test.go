package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestConfigChangeError(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		want    string
		notWant string
	}{
		{
			name: "no domain",
			err:  &apiStatusError{Status: http.StatusConflict, Body: []byte(`{"error":"x","reason":"no_domain"}`), msg: "POST /x: x"},
			want: "file-1 belongs to no domain",
		},
		{
			name:    "other conflict keeps the API message",
			err:     &apiStatusError{Status: http.StatusConflict, Body: []byte(`{"error":"same","reason":"already_current"}`), msg: "POST /x: same"},
			want:    "POST /x: same",
			notWant: "no domain",
		},
		{
			name: "plain error",
			err:  errors.New("connection refused"),
			want: "connection refused",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := configChangeError("config rollback", "file-1", tc.err)
			if !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want it to contain %q", got, tc.want)
			}
			if tc.notWant != "" && strings.Contains(got, tc.notWant) {
				t.Errorf("got %q, must not contain %q", got, tc.notWant)
			}
		})
	}
}
