package helperprotocol

import (
	"fmt"
	"strings"
	"testing"
)

func TestManagedWithheldRoutesRoundTrip(t *testing.T) {
	if note := ManagedWithheldRoutes(nil); note != "" {
		t.Fatalf("note without routes = %q", note)
	}
	if _, ok := ParseManagedWithheldRoutes("applied 2 managed files"); ok {
		t.Fatal("result without a note parsed as withheld")
	}
	reason := `raw apache config for a.example.com: "<IfModule>" is not allowed; fix it`
	result := "applied" + ManagedWithheldRoutes([]WithheldRoute{{ArtifactID: "dom-1", Reason: reason}, {ArtifactID: "dom-2", NoFile: true}}) + "; " + ManagedLeftoverVhostsNote + "x.conf"
	routes, ok := ParseManagedWithheldRoutes(result)
	if !ok || len(routes) != 2 || routes["dom-1"].Reason != reason || routes["dom-1"].NoFile || !routes["dom-2"].NoFile {
		t.Fatalf("parsed %v, %v from %q", routes, ok, result)
	}
}

// Many refusals must not push the receipt over its bound; the ones left out
// still count as held back.
func TestManagedWithheldRoutesIsBounded(t *testing.T) {
	var routes []WithheldRoute
	for i := range 200 {
		routes = append(routes, WithheldRoute{ArtifactID: fmt.Sprintf("dom-%d", i), Reason: strings.Repeat("r", 400)})
	}
	note := ManagedWithheldRoutes(routes)
	if len(note) > maxManagedWithheldNoteBytes {
		t.Fatalf("note is %d bytes", len(note))
	}
	if reasons, ok := ParseManagedWithheldRoutes(note); !ok || len(reasons) == 0 {
		t.Fatalf("bounded note parsed as %v, %v", reasons, ok)
	}
}

func TestManagedApacheVhostKeyLoadsWildcardsLast(t *testing.T) {
	ordered := []string{"0.example.com", "App.example.com", "app.example.com", "zz.example.com", "*.a.sub.example.com", "*.sub.example.com", "*.example.com"}
	for i := 1; i < len(ordered); i++ {
		if a, b := ManagedApacheVhostKey(ordered[i-1]), ManagedApacheVhostKey(ordered[i]); a >= b {
			t.Errorf("%s (%s) must load before %s (%s)", ordered[i-1], a, ordered[i], b)
		}
	}
}
