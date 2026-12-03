package eventhub

import "strings"

// FromAudit maps an audit entry to the change hints it stands for: always
// TopicAudit (the activity log grew), plus the topic of the changed object.
func FromAudit(entityType, entityID string) []Event {
	evs := []Event{{Topic: TopicAudit}}
	if t := auditTopic(entityType); t != "" {
		evs = append(evs, Event{Topic: t, ID: entityID})
	}
	return evs
}

func auditTopic(entityType string) string {
	switch {
	case entityType == "domain" || entityType == "zone":
		return TopicDomain
	case entityType == "agent":
		return TopicAgent
	case entityType == "server":
		return TopicServer
	case entityType == "certificate":
		return TopicCert
	case entityType == "config_artifact":
		return TopicArtifact
	case strings.HasPrefix(entityType, "recovery"):
		return TopicRecovery
	case entityType == "provider" || entityType == "setting" || entityType == "discovery_source":
		return TopicAttention
	}
	return ""
}
