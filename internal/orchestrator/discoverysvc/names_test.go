package discoverysvc

import (
	"reflect"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestNameConflicts(t *testing.T) {
	existing := []models.Server{{Name: "Web"}, {Name: "db "}}
	mk := func(id, name string) *models.Server { return &models.Server{ExternalID: id, Name: name} }
	tests := []struct {
		name     string
		toCreate []*models.Server
		want     []NameConflict
	}{
		{name: "all free", toCreate: []*models.Server{mk("1", "cache"), mk("2", "queue")}},
		{name: "taken on the agent, case-insensitive", toCreate: []*models.Server{mk("1", "WEB"), mk("2", "queue")},
			want: []NameConflict{{ExternalID: "1", Name: "WEB"}}},
		{name: "twice in the selection", toCreate: []*models.Server{mk("1", "cache"), mk("2", "Cache")},
			want: []NameConflict{{ExternalID: "2", Name: "Cache", InSelection: true}}},
		{name: "both kinds, every row named", toCreate: []*models.Server{mk("1", "db"), mk("2", "x"), mk("3", "X"), mk("4", "web")},
			want: []NameConflict{{ExternalID: "1", Name: "db"}, {ExternalID: "3", Name: "X", InSelection: true}, {ExternalID: "4", Name: "web"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nameConflicts(existing, tc.toCreate); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("nameConflicts = %+v, want %+v", got, tc.want)
			}
		})
	}
}
