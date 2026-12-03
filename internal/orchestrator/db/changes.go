package db

import (
	"database/sql"
	"strconv"

	"github.com/NurRobin/NurProxy/internal/orchestrator/eventhub"
)

// SetChangeNotify registers a callback for the writes that change what the
// dashboard shows: domain, agent, certificate and config-artifact state. It
// gets a topic (eventhub.Topic*) and the object's id. Writes that only stamp
// a time (last_seen, last_synced) are not reported. Like SetAuditNotify it
// must be set before the database is used concurrently, and the callback must
// not block. Nil disables it.
func (d *DB) SetChangeNotify(fn func(topic, id string)) {
	d.changeNotify = fn
}

func (d *DB) changed(topic, id string) {
	if d.changeNotify != nil {
		d.changeNotify(topic, id)
	}
}

func (d *DB) domainChanged(id int64) {
	d.changed(eventhub.TopicDomain, strconv.FormatInt(id, 10))
}

func (d *DB) agentChanged(id string)    { d.changed(eventhub.TopicAgent, id) }
func (d *DB) certChanged(host string)   { d.changed(eventhub.TopicCert, host) }
func (d *DB) artifactChanged(id string) { d.changed(eventhub.TopicArtifact, id) }

// rowsChanged reports whether res touched a row.
func rowsChanged(res interface{ RowsAffected() (int64, error) }) bool {
	n, _ := res.RowsAffected()
	return n > 0
}

// commitArtifactChange commits tx and reports the artifact as changed.
func (d *DB) commitArtifactChange(tx *sql.Tx, id string) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	d.artifactChanged(id)
	return nil
}
