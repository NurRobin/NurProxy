package rfc2136

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// kind says what a request is for, which decides how its answer is judged.
type kind int

const (
	// kindQuery reads records; NXDOMAIN is an empty answer.
	kindQuery kind = iota
	// kindUpdate writes records; every non-zero response code is an error.
	kindUpdate
	// kindProbe only checks the key and the connection: any response code
	// is fine as long as the server raised no TSIG error.
	kindProbe
	// kindCheck is an update that only holds prerequisites. NXDOMAIN and
	// YXRRSET are its answers, not errors.
	kindCheck
)

// accepts reports whether rcode is an answer to a request of this kind.
func (k kind) accepts(rcode int) bool {
	switch rcode {
	case dns.RcodeSuccess:
		return true
	case dns.RcodeNameError:
		return k == kindQuery || k == kindCheck
	case dns.RcodeYXRrset:
		return k == kindCheck
	}
	return false
}

// exchange signs m with the config's key, sends it over TCP and turns every
// failure into a message an operator can act on. A reply that is not signed
// is only accepted as an error answer (or for a probe): a successful answer
// without a valid signature could come from anyone on the path.
func (p *Provider) exchange(ctx context.Context, c *config, m *dns.Msg, k kind) (*dns.Msg, error) {
	isUpdate := k == kindUpdate || k == kindCheck
	m.SetTsig(c.keyName, c.algorithm, tsigFudge, p.now().Unix())
	client := &dns.Client{
		Net:        "tcp",
		Timeout:    exchangeTimeout,
		TsigSecret: map[string]string{c.keyName: c.secret},
	}
	r, _, err := client.ExchangeContext(ctx, m, c.server)
	if r != nil {
		if t := r.IsTsig(); t != nil && t.Error != dns.RcodeSuccess {
			return nil, c.tsigError(t.Error)
		}
		if k == kindProbe && err == nil {
			return r, nil
		}
		if k != kindProbe && !k.accepts(r.Rcode) {
			return nil, c.rcodeError(m, r.Rcode, isUpdate)
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, dns.ErrSig):
			return nil, fmt.Errorf("rfc2136: the reply from %s does not carry a valid signature for key %s: check the secret and algorithm", c.server, c.keyLabel())
		case errors.Is(err, dns.ErrTime):
			return nil, c.tsigError(dns.RcodeBadTime)
		}
		return nil, c.redact(fmt.Errorf("rfc2136: %s: %w", c.server, err))
	}
	if r.IsTsig() == nil {
		return nil, fmt.Errorf("rfc2136: %s answered without a TSIG signature; the server may not know key %s", c.server, c.keyLabel())
	}
	return r, nil
}

func (c *config) keyLabel() string { return strings.TrimSuffix(c.keyName, ".") }

func (c *config) zoneLabel() string { return strings.TrimSuffix(c.zone, ".") }

// tsigError explains a TSIG error code the server put into its reply.
func (c *config) tsigError(code uint16) error {
	switch code {
	case dns.RcodeBadKey:
		return fmt.Errorf("rfc2136: %s does not know TSIG key %s with algorithm %s (BADKEY): check the key name and algorithm", c.server, c.keyLabel(), strings.TrimSuffix(c.algorithm, "."))
	case dns.RcodeBadSig:
		return fmt.Errorf("rfc2136: %s rejected the signature of key %s (BADSIG): the secret does not match the server's key", c.server, c.keyLabel())
	case dns.RcodeBadTime:
		return fmt.Errorf("rfc2136: the clocks of NurProxy and %s differ by more than %d seconds (BADTIME): sync both with NTP", c.server, tsigFudge)
	}
	return fmt.Errorf("rfc2136: %s rejected key %s (TSIG error %s)", c.server, c.keyLabel(), rcodeName(int(code)))
}

// rcodeError explains a DNS response code.
func (c *config) rcodeError(m *dns.Msg, rcode int, isUpdate bool) error {
	name := ""
	switch {
	case len(m.Ns) > 0:
		name = strings.TrimSuffix(m.Ns[0].Header().Name, ".")
	case len(m.Answer) > 0:
		name = strings.TrimSuffix(m.Answer[0].Header().Name, ".")
	case len(m.Question) > 0:
		name = strings.TrimSuffix(m.Question[0].Name, ".")
	}
	switch rcode {
	case dns.RcodeRefused:
		if isUpdate {
			// PowerDNS answers a wrong secret or an unknown key with a bare
			// REFUSED too, so the message names every cause.
			return fmt.Errorf("rfc2136: %s refused the update of %s (REFUSED): it does not accept key %s for zone %s. Check the key name, secret and algorithm, and that the key may update the zone (update-policy in BIND; TSIG-ALLOW-DNSUPDATE and ALLOW-DNSUPDATE-FROM in PowerDNS)", c.server, name, c.keyLabel(), c.zoneLabel())
		}
		return fmt.Errorf("rfc2136: %s refused the query for %s (REFUSED): allow queries from NurProxy for zone %s", c.server, name, c.zoneLabel())
	case dns.RcodeNotAuth:
		return fmt.Errorf("rfc2136: %s is not authoritative for zone %s or does not accept key %s (NOTAUTH)", c.server, c.zoneLabel(), c.keyLabel())
	case dns.RcodeNotZone:
		return fmt.Errorf("rfc2136: %s is outside zone %s (NOTZONE)", name, c.zoneLabel())
	case dns.RcodeYXDomain:
		return fmt.Errorf("rfc2136: %s already has records, a CNAME needs the name to itself (YXDOMAIN)", name)
	case dns.RcodeYXRrset:
		return fmt.Errorf("rfc2136: %s has a CNAME, no other record can go next to it (YXRRSET)", name)
	case dns.RcodeNotImplemented:
		return fmt.Errorf("rfc2136: %s does not accept dynamic updates (NOTIMP); enable them for zone %s", c.server, c.zoneLabel())
	}
	return fmt.Errorf("rfc2136: %s answered %s for %s", c.server, rcodeName(rcode), name)
}

func rcodeName(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

// redact removes the secret from an error that passed through code outside
// this package. miekg/dns does not put it into messages today; this keeps it
// that way if a future version does.
func (c *config) redact(err error) error {
	if err == nil || c.secret == "" || !strings.Contains(err.Error(), c.secret) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), c.secret, "[redacted]"))
}
