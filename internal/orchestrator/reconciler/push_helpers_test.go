package reconciler

import (
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// intentSetFor is the intent set pushAgent would publish for desired, built
// from a fresh snapshot. Tests may pass routes no stored domain backs, so the
// certificates of their hosts are added to the snapshot.
func (r *Reconciler) intentSetFor(agent *models.Agent, desired map[string]desiredRoute, keepExtra []string) proxymodel.IntentSet {
	snap, err := r.db.LoadAgentPushSnapshot(agent.ID)
	if err != nil {
		panic(err)
	}
	hosts := make([]string, 0, len(desired))
	for fqdn := range desired {
		hosts = append(hosts, fqdn)
	}
	extra, err := r.db.LoadCertBundles(hosts)
	if err != nil {
		panic(err)
	}
	for host, c := range extra {
		if _, ok := snap.Certs[host]; !ok {
			snap.Certs[host] = *c
		}
	}
	return r.intentSet(agent, snap, desired, keepExtra, time.Now())
}

// gatherCertOnlyCerts builds agent's desired state, stores its status changes
// and returns the cert bundles of its cert-only domains.
func (r *Reconciler) gatherCertOnlyCerts(agent *models.Agent) []proxymodel.CertBundle {
	desired, keep, err := r.buildDesiredRoutes(agent)
	if err != nil {
		panic(err)
	}
	var out []proxymodel.CertBundle
	for _, b := range r.intentSetFor(agent, desired, keep).Certs {
		if _, routed := desired[b.Host]; !routed {
			out = append(out, b)
		}
	}
	return out
}

// gatherCerts returns the cert bundles of the desired routes alone.
func (r *Reconciler) gatherCerts(desired map[string]desiredRoute) []proxymodel.CertBundle {
	hosts := map[string]struct{}{}
	for fqdn := range desired {
		hosts[fqdn] = struct{}{}
	}
	stores := make([]string, 0, len(hosts))
	for h := range hosts {
		stores = append(stores, h)
	}
	snapCerts, err := r.db.LoadCertBundles(stores)
	if err != nil {
		panic(err)
	}
	var needs []certNeed
	for fqdn, d := range desired {
		if snapCerts[fqdn] != nil {
			needs = append(needs, certNeed{host: fqdn, storeHost: fqdn, materialize: d.intent.IsRaw()})
		}
	}
	return assembleIntentSet(&models.Agent{}, nil, nil, needs, nil, snapCerts, nil).Certs
}

// applyIntentFromSet normalizes set and binds it to the helper the way
// publishIntentSet does.
func applyIntentFromSet(agentID, helperInstanceID string, set proxymodel.IntentSet, issued time.Time) (helperprotocol.ApplyIntent, error) {
	set = helperprotocol.NormalizeManagedIntentSet(set)
	revision, err := helperprotocol.Digest(set)
	if err != nil {
		return helperprotocol.ApplyIntent{}, err
	}
	return buildApplyIntent(agentID, helperInstanceID, set, revision, issued)
}
