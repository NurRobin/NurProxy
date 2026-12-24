package mcp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWrongKeysLockOutIPv6Prefix: guesses from changing addresses of one /64
// share a budget, like the dashboard login.
func TestWrongKeysLockOutIPv6Prefix(t *testing.T) {
	h, d := testHandler(t)
	enable(t, d)
	last := 0
	for i := range 11 {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:4711", i+1)
		r.Header.Set("Authorization", "Bearer wrong")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		last = w.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("11th wrong key from one /64 = %d, want 429", last)
	}
}
