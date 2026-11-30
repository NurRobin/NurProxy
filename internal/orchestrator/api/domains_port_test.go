package api

import (
	"net/http"
	"strconv"
	"testing"
)

// PUT /domains/{id} checks the port like create does, so the dashboard's
// Target block (and the CLI) cannot store a port no upstream can listen on.
func TestUpdateDomainPortRange(t *testing.T) {
	cases := []struct {
		name string
		port int
		want int
	}{
		{name: "zero", port: 0, want: http.StatusBadRequest},
		{name: "negative", port: -1, want: http.StatusBadRequest},
		{name: "above range", port: 65536, want: http.StatusBadRequest},
		{name: "lowest", port: 1, want: http.StatusOK},
		{name: "highest", port: 65535, want: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			domainID, _ := seedDomainTopology(t, srv, cookie)
			before, err := database.GetDomain(domainID)
			if err != nil {
				t.Fatal(err)
			}
			w := doRequest(t, handler, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(domainID, 10), map[string]any{"port": tc.port}, cookie)
			if w.Code != tc.want {
				t.Fatalf("port %d: got %d, want %d: %s", tc.port, w.Code, tc.want, w.Body.String())
			}
			after, err := database.GetDomain(domainID)
			if err != nil {
				t.Fatal(err)
			}
			wantPort := before.Port
			if tc.want == http.StatusOK {
				wantPort = tc.port
			}
			if after.Port != wantPort {
				t.Fatalf("stored port = %d, want %d", after.Port, wantPort)
			}
		})
	}
}
