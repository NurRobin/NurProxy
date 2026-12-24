package all

import (
	"os"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
)

// The READMEs and the first-run guide link the guide of every DNS provider
// that ships, so a new provider cannot be missing from them.
func TestDocsLinkEveryProvider(t *testing.T) {
	docs := []struct{ file, link string }{
		{"README.md", "(wiki/%s.md)"},
		{"README.de.md", "(wiki/%s.md)"},
		{"wiki/getting-started.md", "(%s)"},
	}
	for _, doc := range docs {
		text, err := os.ReadFile("../../../" + doc.file)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range provider.List() {
			link := strings.Replace(doc.link, "%s", info.HelpPage, 1)
			if info.HelpPage == "" || !strings.Contains(string(text), link) {
				t.Errorf("%s does not link %s for provider %s", doc.file, link, info.ID)
			}
		}
	}
}
