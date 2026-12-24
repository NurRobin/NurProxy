package proxymodel

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestErrorPageWireBytes: the estimate must be what encoding/json writes, or
// the page budget would let a push grow past what an agent reads.
func TestErrorPageWireBytes(t *testing.T) {
	var ascii strings.Builder
	for c := range 128 {
		ascii.WriteByte(byte(c))
	}
	for _, html := range []string{
		"", "plain", "<table><tr><td>a & b</td></tr></table>", ascii.String(),
		"Grüße 🚧\r\n\t\"quoted\\\"", "line\u2028para\u2029end\u2027",
	} {
		b, err := json.Marshal(html)
		if err != nil {
			t.Fatal(err)
		}
		if got := ErrorPageWireBytes(html); got != len(b) {
			t.Errorf("ErrorPageWireBytes(%q) = %d, want %d", html, got, len(b))
		}
	}
}
