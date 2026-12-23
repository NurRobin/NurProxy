package api

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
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
	return a.String(), true
}

// badAddressLog remembers, per agent and family, the refused address last
// logged, so an agent that keeps reporting it does not log on every beat.
type badAddressLog struct{ last sync.Map }

func (l *badAddressLog) note(agent, family, raw string) {
	key := agent + "|" + family
	if prev, seen := l.last.Swap(key, raw); seen && prev.(string) == raw {
		return
	}
	log.Printf("agent %s reported %q as its public %s address, which is not a unicast address of that family; ignoring it", agent, raw, family)
}

func (l *badAddressLog) clear(agent, family string) {
	l.last.Delete(agent + "|" + family)
}

// reportedAddresses checks both addresses of an agent's report (agentAddress)
// and logs the refused ones. A refused address counts as not reported.
func (s *Server) reportedAddresses(agent, ip4, ip6 string) (string, string) {
	out := [2]string{}
	for i, f := range []struct {
		raw, family string
		v6          bool
	}{{ip4, "IPv4", false}, {ip6, "IPv6", true}} {
		addr, ok := agentAddress(f.raw, f.v6, s.dnsDryRun)
		if ok {
			s.badAddresses.clear(agent, f.family)
		} else {
			s.badAddresses.note(agent, f.family, f.raw)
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
