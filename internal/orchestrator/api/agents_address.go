package api

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Neither "this network" (0.0.0.0/8) nor the reserved 240.0.0.0/4 can be an
// edge's public address, though IsGlobalUnicast takes both.
var (
	thisNetwork4 = netip.MustParsePrefix("0.0.0.0/8")
	reserved4    = netip.MustParsePrefix("240.0.0.0/4")
)

// agentAddress checks an address an agent reported for one family (v6: the
// IPv6 one) before it is stored. The anchor and the apex records of its
// domains carry it into DNS, so only a unicast address of the right family
// without a zone suffix is taken, in canonical form. Private ranges stay
// allowed: an intranet edge serves under one. Loopback passes only when DNS
// is simulated, where the sandbox stands it in for a public address. ok is
// false for an address that was reported and refused; "" with ok true means
// none was reported.
func agentAddress(raw string, v6, allowLoopback bool) (addr string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	if v6 && (!a.Is6() || a.Is4In6()) || !v6 && !a.Is4() {
		return "", false
	}
	if !a.IsGlobalUnicast() && (!allowLoopback || !a.IsLoopback()) {
		return "", false
	}
	if a.Is4() && (thisNetwork4.Contains(a) || reserved4.Contains(a)) {
		return "", false
	}
	return a.String(), true
}

// badAddressMax is how much of a refused address is logged. The value comes
// from the agent, on registration without any login.
const badAddressMax = 64

// badAddressLogEvery is how often a refused address of one agent is logged.
const badAddressLogEvery = 10 * time.Minute

// badAddressSharedEvery is how often a refused address of a registration or
// a pending agent is logged, for all of them together.
const badAddressSharedEvery = time.Minute

// badAddressLog keeps the log of refused addresses quiet: per adopted agent
// it remembers when one was last logged, whatever the value, so an agent that
// keeps reporting changing junk logs once per badAddressLogEvery. Nothing is
// remembered per agent for a registration or a pending agent, which anyone
// can create: those share one timestamp and log once per
// badAddressSharedEvery between them, so a flood of them costs neither memory
// nor log lines. forget drops an agent's entry when it is rejected or
// deleted; entries past their interval, such as one of an agent deleted by a
// cascade, are pruned whenever a new one is stored.
type badAddressLog struct {
	last sync.Map

	mu     sync.Mutex
	shared time.Time
}

func (l *badAddressLog) note(agent, family, raw string, remember bool, now time.Time) {
	if remember {
		if prev, seen := l.last.Load(agent); seen && now.Sub(prev.(time.Time)) < badAddressLogEvery {
			return
		}
		l.prune(now)
		l.last.Store(agent, now)
	} else {
		l.mu.Lock()
		quiet := !l.shared.IsZero() && now.Sub(l.shared) < badAddressSharedEvery
		if !quiet {
			l.shared = now
		}
		l.mu.Unlock()
		if quiet {
			return
		}
	}
	if len(raw) > badAddressMax {
		raw = raw[:badAddressMax] + "..."
	}
	log.Printf("agent %s reported %q as its public %s address, which is not a unicast address of that family; ignoring it", agent, raw, family)
}

// prune drops the entries whose interval is over: they no longer hold a log
// line back, and the agent may be gone.
func (l *badAddressLog) prune(now time.Time) {
	l.last.Range(func(k, v any) bool {
		if now.Sub(v.(time.Time)) >= badAddressLogEvery {
			l.last.Delete(k)
		}
		return true
	})
}

func (l *badAddressLog) forget(agent string) {
	l.last.Delete(agent)
}

// reportedAddresses checks both addresses of an agent's report (agentAddress)
// and logs the refused ones; remember is false for a registration or a
// pending agent (badAddressLog). A refused address counts as not reported.
func (s *Server) reportedAddresses(agent string, remember bool, ip4, ip6 string) (string, string) {
	out := [2]string{}
	for i, f := range []struct {
		raw, family string
		v6          bool
	}{{ip4, "IPv4", false}, {ip6, "IPv6", true}} {
		addr, ok := agentAddress(f.raw, f.v6, s.dnsDryRun)
		if !ok {
			s.badAddresses.note(agent, f.family, f.raw, remember, time.Now())
		}
		out[i] = addr
	}
	return out[0], out[1]
}

// anchorNameTaken refuses an agent FQDN that is the apex of a zone where an
// apex domain gets A/AAAA records: the agent's anchor records would share
// the name with the domain's, and each side would take the other's records
// for its own.
func (s *Server) anchorNameTaken(fqdn string) *fqdnError {
	id, found, err := s.db.ApexAddressDomainAt(fqdn)
	if err != nil {
		return &fqdnError{http.StatusInternalServerError, "failed to check the FQDN against apex domains"}
	}
	if found {
		return &fqdnError{http.StatusConflict, fmt.Sprintf("%s is the apex of a zone whose domain %d gets the A/AAAA records of its agent there; an agent's anchor records cannot share that name. Use a name such as edge1.%s", fqdn, id, fqdn)}
	}
	return nil
}
