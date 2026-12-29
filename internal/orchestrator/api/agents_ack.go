package api

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ackInputs is everything an apply-ACK is compared against. It is read
// before the ACK's transaction: the writer pool has one connection, and the
// transaction holds it.
type ackInputs struct {
	artifacts map[string]models.ConfigArtifact // the reported artifacts that exist
	occupants map[string]ackOccupant           // by artifact id, for reported artifacts that are new or changed their target
	domains   []models.Domain                  // the agent's primary domains
	standby   map[int64]models.Domain          // domains of reported standby routes
	zones     map[string]string
	certHosts map[string]bool
	// backupOf are the domains this agent holds a standby route for.
	backupOf map[int64]bool
}

// ownsDomainArtifact reports whether the agent may create the artifact of a
// domain: its primary route ("dom-<id>") for a domain on one of its servers,
// a standby route ("dom-<id>-sb-...") for a domain it is a backup of.
// Any other id of the dom- family (another agent's standby id) is refused.
func (in *ackInputs) ownsDomainArtifact(agentID, artifactID string, domainID int64) bool {
	if standbyDomainID(agentID, artifactID) != nil {
		return in.backupOf[domainID]
	}
	if artifactID != "dom-"+strconv.FormatInt(domainID, 10) {
		return false
	}
	for i := range in.domains {
		if in.domains[i].ID == domainID {
			return true
		}
	}
	return false
}

// ackOccupant is the artifact already on a new artifact's target, if any.
type ackOccupant struct {
	art *models.ConfigArtifact
	err error
}

// ackAudit is an audit line an ACK writes with its other writes.
type ackAudit struct {
	entityType, entityID, action, details string
}

func (s *Server) loadAckInputs(agentID string, reports []proxymodel.ArtifactReport) (*ackInputs, error) {
	in := &ackInputs{occupants: map[string]ackOccupant{}}
	ids := make([]string, 0, len(reports))
	var standbyIDs []int64
	for i := range reports {
		if reports[i].ArtifactID == "" {
			continue
		}
		ids = append(ids, reports[i].ArtifactID)
		if domainID := standbyDomainID(agentID, reports[i].ArtifactID); domainID != nil {
			standbyIDs = append(standbyIDs, *domainID)
		}
	}
	var err error
	if in.artifacts, err = s.db.ConfigArtifactsByID(ids); err != nil {
		return nil, err
	}
	for i := range reports {
		rep := &reports[i]
		if rep.ArtifactID == "" || rep.Error != "" {
			continue
		}
		if existing, ok := in.artifacts[rep.ArtifactID]; ok && !targetMoved(&existing, agentID, rep) {
			continue
		}
		occ, oErr := s.db.GetConfigArtifactByTarget(agentID, rep.TargetKind, rep.TargetPath)
		in.occupants[rep.ArtifactID] = ackOccupant{art: occ, err: oErr}
	}
	if in.domains, err = s.db.ListDomainsByAgent(agentID); err != nil {
		return nil, err
	}
	if in.standby, err = s.db.DomainsByID(standbyIDs); err != nil {
		return nil, err
	}
	if len(standbyIDs) > 0 {
		backups, err := s.db.ListStandbyDomains(agentID)
		if err != nil {
			return nil, err
		}
		in.backupOf = make(map[int64]bool, len(backups))
		for i := range backups {
			in.backupOf[backups[i].Domain.ID] = true
		}
	}
	if in.zones, err = s.db.ZoneNames(); err != nil {
		return nil, err
	}
	var hosts []string
	addHosts := func(dom *models.Domain) {
		if zoneName, ok := in.zones[dom.ZoneID]; ok {
			hosts = append(hosts, dom.FQDN(zoneName))
			if wild := caddygen.WildcardCertHost(*dom, zoneName); wild != "" {
				hosts = append(hosts, wild)
			}
		}
	}
	for i := range in.domains {
		addHosts(&in.domains[i])
	}
	for _, dom := range in.standby {
		addHosts(&dom)
	}
	if in.certHosts, err = s.db.CertificateHostsAmong(hosts); err != nil {
		return nil, err
	}
	return in, nil
}

// targetMoved reports whether the agent applied its artifact to another
// target than the stored one: a Caddy route with a new @id, or the file of a
// renamed host.
func targetMoved(existing *models.ConfigArtifact, agentID string, rep *proxymodel.ArtifactReport) bool {
	return existing.AgentID == agentID && rep.Error == "" && rep.TargetPath != "" &&
		(existing.Target.Kind != rep.TargetKind || existing.Target.Path != rep.TargetPath)
}

// replaceableAdoption reports whether art is a generated file the agent
// adopted after a restart, before its domain's artifact claimed the target.
func replaceableAdoption(art *models.ConfigArtifact, agentID string) bool {
	return art.Source == models.ArtifactSourceGenerated && strings.HasPrefix(art.ID, "adopt-"+agentID+"-")
}

// targetMoves returns the stored artifacts whose target the ACK changes. A
// target may be held by another artifact that moves away in the same ACK. An
// artifact whose new target stays occupied keeps its old one, and so does
// every artifact waiting for that one.
func (in *ackInputs) targetMoves(agentID string, reports []proxymodel.ArtifactReport) []db.ArtifactMove {
	var moves []db.ArtifactMove
	moving := map[string]bool{}
	claimed := map[models.Target]bool{}
	for i := range reports {
		rep := &reports[i]
		existing, ok := in.artifacts[rep.ArtifactID]
		if !ok || moving[rep.ArtifactID] || !targetMoved(&existing, agentID, rep) {
			continue
		}
		target := models.Target{Kind: rep.TargetKind, Path: rep.TargetPath}
		if claimed[target] {
			log.Printf("ack: artifact %s reports target %s, which another artifact reports too; keeping %s", rep.ArtifactID, target.Path, existing.Target.Path)
			continue
		}
		claimed[target] = true
		moving[rep.ArtifactID] = true
		moves = append(moves, db.ArtifactMove{ID: rep.ArtifactID, Target: target})
	}
	for blocked := true; blocked; {
		blocked = false
		kept := moves[:0]
		for _, m := range moves {
			occ := in.occupants[m.ID]
			m.Replaces = ""
			switch {
			case occ.err != nil:
				log.Printf("ack: failed to look up target %s of artifact %s: %v", m.Target.Path, m.ID, occ.err)
			case occ.art == nil || moving[occ.art.ID]:
				kept = append(kept, m)
				continue
			case replaceableAdoption(occ.art, agentID) && domainIDFromArtifactID(m.ID) != nil:
				m.Replaces = occ.art.ID
				kept = append(kept, m)
				continue
			default:
				log.Printf("ack: target %s of artifact %s is still held by artifact %s", m.Target.Path, m.ID, occ.art.ID)
			}
			delete(moving, m.ID)
			blocked = true
		}
		moves = kept
	}
	return moves
}

// standbyDomainID is the domain of a failover standby artifact of agentID,
// or nil for any other artifact.
func standbyDomainID(agentID, artifactID string) *int64 {
	domainID := domainIDFromArtifactID(artifactID)
	if domainID == nil || artifactID != db.StandbyArtifactID(*domainID, agentID) {
		return nil
	}
	return domainID
}

// certStored reports whether the certificate dom is served with, its own or
// its zone's wildcard, is stored.
func (in *ackInputs) certStored(dom *models.Domain, zoneName string) bool {
	if in.certHosts[dom.FQDN(zoneName)] {
		return true
	}
	wild := caddygen.WildcardCertHost(*dom, zoneName)
	return wild != "" && in.certHosts[wild]
}

// applyRoutesAck stores one apply-ACK: the agent's last_seen, each rendered
// artifact round-tripped into the versioned store, standby readiness, the
// domains' status and the audit lines, in one transaction. Only what changed
// is written.
func (s *Server) applyRoutesAck(r *http.Request, agentID string, reports []proxymodel.ArtifactReport) error {
	in, err := s.loadAckInputs(agentID, reports)
	if err != nil {
		return err
	}

	// Invariant #4: record the options the backend silently dropped, only for a
	// new artifact or changed content, so a route that stays degraded does not
	// repeat the same line on every ACK. Independent of the store write below.
	for i := range reports {
		rep := &reports[i]
		if rep.ArtifactID == "" {
			continue
		}
		existing, found := in.artifacts[rep.ArtifactID]
		if found && existing.AgentID != agentID {
			continue
		}
		if !found || existing.Content != rep.Content {
			s.auditDroppedOptions(r, rep)
		}
	}

	source, _ := r.Context().Value(ctxSource).(string)
	actor := "unknown"
	if a, ok := r.Context().Value(ctxActor).(string); ok {
		actor = a
	}
	return s.db.ApplyAck(func(tx *db.AckTx) error {
		// An ack is also a sign of life.
		if err := tx.TouchAgent(agentID); err != nil {
			log.Printf("ack: failed to refresh last_seen for agent %s: %v", agentID, err)
		}
		// Before any artifact is created: a new one may take a target that a
		// stored one leaves.
		if err := tx.MoveArtifactTargets(in.targetMoves(agentID, reports)); err != nil {
			log.Printf("ack: failed to update artifact targets of agent %s: %v", agentID, err)
		}
		var audits []ackAudit
		for i := range reports {
			audits = append(audits, storeArtifactReport(tx, in, agentID, &reports[i])...)
			recordStandbyReport(tx, in, agentID, &reports[i])
		}
		convergeAckedDomains(tx, in, reports)
		for _, a := range audits {
			if err := tx.Audit(&models.AuditLogEntry{
				EntityType: a.entityType, EntityID: a.entityID, Action: a.action,
				Actor: actor, Source: source, Details: a.details,
			}); err != nil {
				log.Printf("failed to insert audit log: %v", err)
			}
		}
		return nil
	})
}

// storeArtifactReport round-trips one agent-rendered artifact into the central
// versioned store (§3/B1): created on first sight (version 1), a new version
// on semantic change, nothing for an unchanged re-ACK of a live artifact. A
// failed apply flags the stored artifact apply_failed instead of versioning
// the content that never went live. Store failures are logged, not fatal to
// the ACK: the agent already applied, and status convergence must proceed.
func storeArtifactReport(tx *db.AckTx, in *ackInputs, agentID string, rep *proxymodel.ArtifactReport) []ackAudit {
	if rep.ArtifactID == "" {
		return nil
	}
	existing, found := in.artifacts[rep.ArtifactID]

	// Ownership guard: artifact IDs are a global namespace, but an agent may only
	// mutate its OWN artifacts.
	if found && existing.AgentID != agentID {
		log.Printf("ack: agent %s attempted to write artifact %s owned by agent %s; refusing", agentID, rep.ArtifactID, existing.AgentID)
		return nil
	}

	if rep.Error != "" {
		// The same failure reported again changes nothing and is not news.
		repeated := found && existing.ApplyState == models.ArtifactStateApplyFailed && existing.LastError == rep.Error
		if found && !repeated {
			if err := tx.SetArtifactApplyState(rep.ArtifactID, models.ArtifactStateApplyFailed, rep.Error); err != nil {
				log.Printf("ack: failed to flag artifact %s apply_failed: %v", rep.ArtifactID, err)
			}
		}
		if repeated {
			return nil
		}
		return []ackAudit{{entityType: "config_artifact", entityID: rep.ArtifactID, action: "apply_failed", details: rep.Error}}
	}

	if !found {
		domainID := domainIDFromArtifactID(rep.ArtifactID)
		// A new domain artifact must belong to a domain this agent serves:
		// otherwise an agent could plant an artifact for someone else's domain.
		if domainID != nil && !in.ownsDomainArtifact(agentID, rep.ArtifactID, *domainID) {
			log.Printf("ack: agent %s reported artifact %s for domain %d it does not serve; refusing", agentID, rep.ArtifactID, *domainID)
			return nil
		}
		art := &models.ConfigArtifact{
			ID:      rep.ArtifactID,
			AgentID: agentID,
			Backend: rep.Backend,
			Target: models.Target{
				Kind: rep.TargetKind,
				Path: rep.TargetPath,
			},
			Source:   models.ArtifactSourceGenerated,
			DomainID: domainID,
			Content:  rep.Content,
			Enabled:  rep.Enabled,
		}
		occ := in.occupants[rep.ArtifactID]
		var err error
		switch {
		case occ.err != nil:
			err = occ.err
		case occ.art != nil && replaceableAdoption(occ.art, agentID) && domainID != nil:
			err = tx.ReplaceArtifactTarget(occ.art.ID, art, "agent:"+agentID, "canonical apply after restart adoption")
		default:
			err = tx.CreateArtifact(art, "agent:"+agentID, "initial apply")
		}
		if err != nil {
			log.Printf("ack: failed to create artifact %s: %v", rep.ArtifactID, err)
			return nil
		}
		return []ackAudit{{entityType: "config_artifact", entityID: rep.ArtifactID, action: "apply", details: "initial apply (" + rep.Host + ")"}}
	}

	// The host runs exactly the stored bytes and nothing is flagged: appending
	// would only stamp updated_at.
	if existing.Content == rep.Content && !existing.Drifted && existing.ApplyState == models.ArtifactStateLive &&
		existing.LastError == "" && existing.DriftContent == "" {
		return nil
	}
	// An ACK reports what the host now runs; it never changes who owns the
	// artifact. A manual (pinned) artifact stays manual.
	live, err := tx.AppendArtifactVersion(rep.ArtifactID, rep.Content, existing.Source, "agent:"+agentID, "apply")
	if err != nil {
		log.Printf("ack: failed to append artifact %s version: %v", rep.ArtifactID, err)
		return nil
	}
	// Only a genuine version bump is a config change worth an audit line.
	if live != existing.LiveVersion {
		return []ackAudit{{entityType: "config_artifact", entityID: rep.ArtifactID, action: "apply", details: fmt.Sprintf("applied version %d (%s)", live, rep.Host)}}
	}
	return nil
}

// recordStandbyReport stores whether a backup agent's standby route for a
// domain is ready to take over (#74): applied without error, and, for a
// domain on central TLS, with its certificate in the store, which every push
// installs before the apply. Reports for other artifacts are ignored.
func recordStandbyReport(tx *db.AckTx, in *ackInputs, agentID string, rep *proxymodel.ArtifactReport) {
	domainID := standbyDomainID(agentID, rep.ArtifactID)
	if domainID == nil {
		return
	}
	dom, ok := in.standby[*domainID]
	if !ok {
		return
	}
	ready, reason := true, ""
	switch {
	case rep.Error != "":
		ready, reason = false, "last standby apply failed: "+rep.Error
	case caddygen.TLSPolicyForDomain(dom) == proxymodel.TLSPolicyCentral && !in.certStoredFor(&dom):
		ready, reason = false, "certificate not installed on the backup yet"
	}
	if err := tx.RecordStandbyApply(*domainID, agentID, ready, reason); err != nil {
		log.Printf("ack: %v", err)
	}
}

func (in *ackInputs) certStoredFor(dom *models.Domain) bool {
	zoneName, ok := in.zones[dom.ZoneID]
	return ok && in.certStored(dom, zoneName)
}

// convergeAckedDomains sets each of the agent's domains from the ACK: error
// with the agent's message for a failed host, applied (active, degraded
// without its central-TLS cert, or its DNS error) for an applied one. A
// domain whose status already matches only gets last_synced stamped.
func convergeAckedDomains(tx *db.AckTx, in *ackInputs, reports []proxymodel.ArtifactReport) {
	applied := make(map[string]bool, len(reports))
	failed := make(map[string]string, len(reports))
	for i := range reports {
		if rep := &reports[i]; rep.Host != "" {
			if rep.Error != "" {
				failed[rep.Host] = rep.Error
			} else {
				applied[rep.Host] = true
			}
		}
	}
	var synced []int64
	for i := range in.domains {
		dom := &in.domains[i]
		if dom.Status == models.DomainStatusDeleting {
			continue
		}
		zoneName, ok := in.zones[dom.ZoneID]
		if !ok {
			continue
		}
		fqdn := dom.FQDN(zoneName)

		if msg, bad := failed[fqdn]; bad {
			if dom.Status != models.DomainStatusError || dom.ErrorMsg != msg {
				if err := tx.SetDomainStatus(dom.ID, models.DomainStatusError, msg); err != nil {
					log.Printf("ack: failed to set domain %d error: %v", dom.ID, err)
				}
			}
			continue
		}
		if !applied[fqdn] {
			continue
		}
		certMissing := caddygen.TLSPolicyForDomain(*dom) == proxymodel.TLSPolicyCentral && !in.certStored(dom, zoneName)
		status, msg := appliedStatus(dom.DNSError, certMissing)
		if dom.Status == status && dom.ErrorMsg == msg {
			synced = append(synced, dom.ID)
			continue
		}
		if err := tx.MarkDomainApplied(dom.ID, certMissing); err != nil {
			log.Printf("ack: failed to mark domain %d applied: %v", dom.ID, err)
		}
	}
	if err := tx.TouchDomainsSynced(synced); err != nil {
		log.Printf("ack: %v", err)
	}
}

// appliedStatus is the status MarkDomainApplied gives a domain: a pending DNS
// error wins, then a missing central-TLS certificate, else active.
func appliedStatus(dnsError string, certMissing bool) (models.DomainStatus, string) {
	switch {
	case dnsError != "":
		return models.DomainStatusError, dnsError
	case certMissing:
		return models.DomainStatusDegraded, db.DegradedPlaintextMessage
	default:
		return models.DomainStatusActive, ""
	}
}
