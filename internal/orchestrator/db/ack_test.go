package db

import (
	"errors"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestApplyAckStepRollsBackOnlyItself(t *testing.T) {
	tests := []struct {
		name     string
		stepErr  error
		wantStep int
	}{
		{"failed step leaves nothing", errors.New("second statement failed"), 0},
		{"successful step commits", nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			err := d.ApplyAck(func(a *AckTx) error {
				if err := a.Audit(&models.AuditLogEntry{Action: "ack_outside", Actor: "test"}); err != nil {
					return err
				}
				stepErr := a.step(func() error {
					if err := insertAuditLog(a.tx, &models.AuditLogEntry{Action: "ack_step", Actor: "test"}); err != nil {
						return err
					}
					return tt.stepErr
				})
				if !errors.Is(stepErr, tt.stepErr) {
					t.Errorf("step error = %v, want %v", stepErr, tt.stepErr)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			count := func(action string) int {
				var n int
				if err := d.sql.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			if got := count("ack_outside"); got != 1 {
				t.Errorf("write outside the step: %d rows, want 1", got)
			}
			if got := count("ack_step"); got != tt.wantStep {
				t.Errorf("write inside the step: %d rows, want %d", got, tt.wantStep)
			}
		})
	}
}
