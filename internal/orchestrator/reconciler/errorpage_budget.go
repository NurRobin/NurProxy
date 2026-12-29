package reconciler

import (
	"log"
	"sort"
	"strings"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// errorPageBudget picks the error page of each route of one push. A domain's
// own page replaces the global one. The distinct pages of a push are bounded
// twice: by proxymodel.MaxErrorPagesBytes, since a larger set fails IntentSet
// validation and would stop the whole push, and the root helper keeps every
// page it replaces or removes in its bounded rollback snapshot (KN-5278); and
// by the snapshot's PagesWireBudget, since an agent drops its stream over a
// push it cannot read. Pages are sent once per digest, so domains sharing a
// page cost it once. A domain whose own page no longer fits gets the global
// page instead (or none), in the order the domains are built.
type errorPageBudget struct {
	snap      *db.AgentPushSnapshot
	spent     int
	wire      int
	counted   map[string]bool
	fallbacks []string
}

func newErrorPageBudget(snap *db.AgentPushSnapshot) *errorPageBudget {
	b := &errorPageBudget{snap: snap, counted: map[string]bool{}}
	// The global page is reserved first, so it always fits as the fallback.
	if snap.ErrorPage != nil {
		b.charge(*snap.ErrorPage)
	}
	return b
}

// pick returns the page dom's route shows, or nil.
func (b *errorPageBudget) pick(dom *models.Domain, fqdn string) *proxymodel.ErrorPage {
	if own, ok := b.snap.DomainErrorPages[dom.ID]; ok {
		if b.fits(own) {
			b.charge(own)
			return &own
		}
		b.fallbacks = append(b.fallbacks, fqdn)
	}
	return b.snap.ErrorPage
}

// pickMaintenance returns the maintenance page dom's route shows: its own
// page when it fits, else the standard one, which buildDesired reserved.
func (b *errorPageBudget) pickMaintenance(dom *models.Domain, fqdn string) proxymodel.ErrorPage {
	if own, ok := b.snap.DomainMaintenancePages[dom.ID]; ok {
		if b.fits(own) {
			b.charge(own)
			return own
		}
		b.fallbacks = append(b.fallbacks, fqdn+" (maintenance)")
	}
	page := errorpage.DefaultMaintenancePage()
	b.charge(page)
	return page
}

func (b *errorPageBudget) fits(p proxymodel.ErrorPage) bool {
	return b.counted[p.Digest] || (b.spent+len(p.HTML) <= proxymodel.MaxErrorPagesBytes &&
		b.wire+proxymodel.ErrorPageWireBytes(p.HTML) <= b.snap.PagesWireBudget)
}

func (b *errorPageBudget) charge(p proxymodel.ErrorPage) {
	if !b.counted[p.Digest] {
		b.counted[p.Digest] = true
		b.spent += len(p.HTML)
		b.wire += proxymodel.ErrorPageWireBytes(p.HTML)
	}
}

// logFallbacks reports the domains whose own page did not fit.
func (b *errorPageBudget) logFallbacks(agent *models.Agent) {
	if len(b.fallbacks) == 0 {
		return
	}
	log.Printf("reconciler: agent %s: own pages of %d domain(s) do not fit into a push (at most %d KiB per agent, %d KiB as sent), they show the global or standard page instead: %s",
		agent.ID, len(b.fallbacks), proxymodel.MaxErrorPagesBytes>>10, b.snap.PagesWireBudget>>10, strings.Join(b.fallbacks, ", "))
}

// sortErrorPages orders pages by digest, so a push carries them in the same
// order every time.
func sortErrorPages(pages []proxymodel.ErrorPage) {
	sort.Slice(pages, func(i, j int) bool { return pages[i].Digest < pages[j].Digest })
}
