package api

import (
	"log"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// maxUnknownActionLogEntries bounds the memory an agent can make the log
// hold by sending many distinct names; past it, new names go unlogged.
const maxUnknownActionLogEntries = 1024

// maxLoggedActionName truncates an agent-chosen name in the log line.
const maxLoggedActionName = 64

// unknownActionLog records which recovery actions an agent reported that this
// orchestrator does not know. The zero value is ready to use.
type unknownActionLog struct {
	mu   sync.Mutex
	seen map[[2]string]struct{}
}

// firstSeen returns the names not reported for agentID before and marks
// them as reported.
func (l *unknownActionLog) firstSeen(agentID string, names []string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var fresh []string
	for _, name := range names {
		key := [2]string{agentID, name}
		if _, ok := l.seen[key]; ok {
			continue
		}
		if len(l.seen) >= maxUnknownActionLogEntries {
			break
		}
		if l.seen == nil {
			l.seen = make(map[[2]string]struct{})
		}
		l.seen[key] = struct{}{}
		fresh = append(fresh, name)
	}
	return fresh
}

// logUnknownRecoveryActions logs, once per agent and action, the capability
// actions dropped while decoding. The rest of the capability is used as is.
func (s *Server) logUnknownRecoveryActions(agentID string, capability *recoverymodel.Capability) {
	if capability == nil || len(capability.Unknown) == 0 {
		return
	}
	for _, name := range s.unknownRecoveryActions.firstSeen(agentID, capability.Unknown) {
		if len(name) > maxLoggedActionName {
			name = name[:maxLoggedActionName] + "..."
		}
		log.Printf("agent %s reports unknown recovery action %q; ignoring it (agent newer than orchestrator?)", agentID, name)
	}
}
