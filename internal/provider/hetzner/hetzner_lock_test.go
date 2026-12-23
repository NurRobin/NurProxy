package hetzner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/hetzner/hetznerfake"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

// readBarrier holds back the answers to RRSet reads until two of them have
// been read, or until wait has passed, and holds back set_records by
// writeDelay. Two writers that are not serialized then both see the same old
// state and patch's full write lands last, which makes a lost update certain
// instead of a matter of scheduling. Serialized writers only lose time.
type readBarrier struct {
	next       http.Handler
	wait       time.Duration
	writeDelay time.Duration

	mu      sync.Mutex
	arrived int
	release chan struct{}
}

func (b *readBarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/actions/set_records") {
		time.Sleep(b.writeDelay)
	}
	if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/rrsets") {
		b.next.ServeHTTP(w, r)
		return
	}
	// The fake answers from its state now; only the delivery waits.
	rec := httptest.NewRecorder()
	b.next.ServeHTTP(rec, r)

	b.mu.Lock()
	b.arrived++
	if b.arrived == 2 {
		close(b.release)
	}
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-time.After(b.wait):
	}

	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// TestConcurrentWritesToOneRRSet runs two writes on the same RRSet at once.
// patch writes the whole value list back, so without serialization the
// other write is undone (lost value, or a deleted value coming back).
func TestConcurrentWritesToOneRRSet(t *testing.T) {
	const zone = "example.com"
	const name = "_acme-challenge"
	fqdn := name + "." + zone
	id := func(content string) string {
		return rrset.ID{Type: "TXT", Name: fqdn, Content: content}.String()
	}
	newValue := "new-a"
	tests := []struct {
		name   string
		second func(context.Context, *Provider, []byte) error
		want   []string
	}{
		{
			name: "patch and patch",
			second: func(ctx context.Context, p *Provider, raw []byte) error {
				v := "new-b"
				return p.PatchRecord(ctx, raw, id("b"), provider.RecordPatch{Content: &v})
			},
			want: []string{`"new-a"`, `"new-b"`},
		},
		{
			name: "patch and create",
			second: func(ctx context.Context, p *Provider, raw []byte) error {
				_, err := p.CreateRecord(ctx, raw, provider.Record{Type: "TXT", Name: fqdn, Content: "c"})
				return err
			},
			want: []string{`"b"`, `"c"`, `"new-a"`},
		},
		{
			name: "patch and delete",
			second: func(ctx context.Context, p *Provider, raw []byte) error {
				return p.DeleteRecord(ctx, raw, id("b"))
			},
			want: []string{`"new-a"`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := hetznerfake.New(fakeCredential)
			fake.AddZone(zone, "primary")
			fake.SetRRSet(zone, name, "TXT", 300, `"a"`, `"b"`)
			srv := httptest.NewServer(&readBarrier{next: fake, wait: 300 * time.Millisecond, writeDelay: 100 * time.Millisecond, release: make(chan struct{})})
			t.Cleanup(srv.Close)
			p := New(srv.URL)
			p.actionPoll = time.Millisecond
			p.retryWait = time.Millisecond
			raw := cfg(fakeCredential, zone)
			ctx := context.Background()

			var wg sync.WaitGroup
			errs := make([]error, 2)
			wg.Add(2)
			go func() {
				defer wg.Done()
				errs[0] = p.PatchRecord(ctx, raw, id("a"), provider.RecordPatch{Content: &newValue})
			}()
			go func() {
				defer wg.Done()
				errs[1] = tc.second(ctx, p, raw)
			}()
			wg.Wait()
			for i, err := range errs {
				if err != nil {
					t.Fatalf("write %d: %v", i+1, err)
				}
			}
			got, _, _ := fake.RRSet(zone, name, "TXT")
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("values = %v, want %v", got, want)
			}
		})
	}
}
