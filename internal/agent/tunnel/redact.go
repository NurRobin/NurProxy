package tunnel

import (
	"bytes"
	"io"
	"log"
	"sync"
)

// redactedMark replaces the token in the connector's output.
const redactedMark = "[redacted]"

// maxPending bounds how much output without a newline is held back.
const maxPending = 64 << 10

// redactor passes the connector's output on line by line with every
// occurrence of the token replaced. Lines are held back until complete, so a
// token split across two writes is masked too.
type redactor struct {
	mu      sync.Mutex
	out     io.Writer
	secret  []byte
	pending []byte
}

func newRedactor(out io.Writer, secret string) *redactor {
	return &redactor{out: out, secret: []byte(secret)}
}

func (r *redactor) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = append(r.pending, p...)
	if i := bytes.LastIndexByte(r.pending, '\n'); i >= 0 {
		r.emit(r.pending[:i+1])
		r.pending = append(r.pending[:0], r.pending[i+1:]...)
	}
	if len(r.pending) > maxPending {
		r.emit(r.pending)
		r.pending = r.pending[:0]
	}
	return len(p), nil
}

// Flush writes out what is held back.
func (r *redactor) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) > 0 {
		r.emit(r.pending)
		r.pending = r.pending[:0]
	}
}

func (r *redactor) emit(b []byte) {
	if len(r.secret) > 0 {
		b = bytes.ReplaceAll(b, r.secret, []byte(redactedMark))
	}
	_, _ = r.out.Write(b)
}

// LogWriter passes each line written to it to the agent log, prefixed with
// prefix. It is where the connector's output goes.
type LogWriter struct {
	Prefix string
}

func (w LogWriter) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(bytes.TrimRight(p, "\n"), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		log.Printf("%s%s", w.Prefix, line)
	}
	return len(p), nil
}
