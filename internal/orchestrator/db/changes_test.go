package db

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

type changeLog struct {
	mu  sync.Mutex
	got []string
}

func (c *changeLog) note(topic, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, topic+":"+id)
}

func (c *changeLog) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.got
	c.got = nil
	return out
}

func TestChangeNotify(t *testing.T) {
	d := testDB(t)
	dom := seedBackupTopology(t, d)
	log := &changeLog{}
	d.SetChangeNotify(log.note)
	id := "domain:1"
	if dom.ID != 1 {
		t.Fatalf("seeded domain id = %d", dom.ID)
	}

	steps := []struct {
		name string
		do   func() error
		want []string
	}{
		{"status", func() error { return d.UpdateDomainStatus(dom.ID, models.DomainStatusError, "x") }, []string{id}},
		{"synced", func() error { return d.MarkDomainSynced(dom.ID) }, []string{id}},
		{"dns error", func() error { return d.SetDomainDNSError(dom.ID, "boom") }, []string{id}},
		{"dns error cleared", func() error { return d.ClearDomainDNSError(dom.ID) }, []string{id}},
		{"no dns error to clear", func() error { return d.ClearDomainDNSError(dom.ID) }, nil},
		{"agent status", func() error { return d.UpdateAgentStatus("agent-a", models.AgentStatusOffline) }, []string{"agent:agent-a"}},
		{"cert", func() error {
			return d.UpsertCertificate(&models.Certificate{Host: "app.example.com", Names: []string{"app.example.com"},
				CertPEM: "c", KeyPEM: "k", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
		}, []string{"cert:app.example.com"}},
		{"cert failure", func() error { return d.RecordCertFailure("app.example.com", "nope", time.Now()) }, []string{"cert:app.example.com"}},
		{"artifact", func() error { createTestArtifact(t, d, "dom-1", "agent-p"); return nil }, []string{"artifact:dom-1"}},
		{"artifact state", func() error { return d.SetConfigArtifactApplyState("dom-1", models.ArtifactStateApplyFailed, "x") }, []string{"artifact:dom-1"}},
		{"delete domain", func() error { return d.DeleteDomain(dom.ID) }, []string{id}},
	}
	for _, st := range steps {
		if err := st.do(); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if got := log.take(); !reflect.DeepEqual(got, st.want) {
			t.Errorf("%s: notified %v, want %v", st.name, got, st.want)
		}
	}
}

func TestChangeNotifyHeartbeatOnlyOnChange(t *testing.T) {
	d := testDB(t)
	a := createTestAgent(t, d)
	log := &changeLog{}
	d.SetChangeNotify(log.note)

	beat := func(u HeartbeatUpdate) []string {
		t.Helper()
		prev, err := d.GetAgent(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ApplyHeartbeat(prev, u); err != nil {
			t.Fatal(err)
		}
		return log.take()
	}
	det := &models.ProxyDetection{Installed: true, Kind: "nginx"}
	if got := beat(HeartbeatUpdate{CaddyRunning: true, Detection: det}); len(got) != 1 {
		t.Fatalf("first beat with news: %v", got)
	}
	if got := beat(HeartbeatUpdate{CaddyRunning: true, Detection: det}); len(got) != 0 {
		t.Fatalf("same beat again notified %v", got)
	}
	if got := beat(HeartbeatUpdate{CaddyRunning: false, Detection: det}); len(got) != 1 {
		t.Fatalf("proxy stopped: %v", got)
	}
}

func TestChangeNotifyAckAfterCommit(t *testing.T) {
	d := testDB(t)
	dom := seedBackupTopology(t, d)
	log := &changeLog{}
	d.SetChangeNotify(log.note)
	err := d.ApplyAck(func(tx *AckTx) error {
		if err := tx.MarkDomainApplied(dom.ID, false); err != nil {
			return err
		}
		if got := log.take(); len(got) != 0 {
			t.Errorf("notified inside the transaction: %v", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !reflect.DeepEqual(got, []string{"domain:1"}) {
		t.Fatalf("after commit: %v", got)
	}
}
