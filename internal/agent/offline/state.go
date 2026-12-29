// Package offline keeps what a restarted agent needs to serve without its
// orchestrator: the last cleanly applied desired state on disk (state.go) and
// the record of how long the agent went without the orchestrator (tracker.go).
package offline

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// FormatVersion is the layout of the state file this build writes and reads.
// A file with another version is ignored: the agent then starts the normal
// way and waits for the orchestrator.
const FormatVersion = 1

const (
	// Dir is the state directory below the agent data dir.
	Dir = "state"
	// FileName is the state file inside Dir.
	FileName = "last-applied.bin"
	// keyInfo binds the derived key to this one use of cert.key.
	keyInfo = "nurproxy-agent last-applied state"
	// maxFileSize bounds what Load reads. A pushed set is at most a few MiB
	// (the stream caps one line at 4 MiB).
	maxFileSize = 16 << 20
)

// magic starts every state file, followed by one format version byte. Both
// are repeated inside the encrypted document, so a changed header does not
// pass as another version.
var magic = []byte("NPLA")

var (
	// ErrNoState: there is no state file.
	ErrNoState = errors.New("no stored state")
	// ErrNoKey: no at-rest key, so the state is neither written nor read.
	ErrNoKey = errors.New("no at-rest key for the stored state")
	// ErrFormat: the file has another format version or no valid header.
	ErrFormat = errors.New("stored state has an unknown format")
	// ErrDecrypt: the file does not decrypt with this agent's key (another
	// key, or the file was changed or cut).
	ErrDecrypt = errors.New("stored state does not decrypt with this agent's key")
	// ErrMismatch: the file belongs to another agent ID or orchestrator.
	ErrMismatch = errors.New("stored state belongs to another agent or orchestrator")
)

// State is the last desired state the agent applied cleanly. Private keys are
// never part of it: they stay in the cert store, encrypted with cert.key.
type State struct {
	FormatVersion   int                  `json:"format_version"`
	AgentID         string               `json:"agent_id"`
	OrchestratorURL string               `json:"orchestrator_url"`
	Revision        string               `json:"revision,omitempty"`
	SavedAt         time.Time            `json:"saved_at"`
	Set             proxymodel.IntentSet `json:"set"`
}

// Store reads and writes the state file of one agent.
type Store struct {
	path            string
	key             []byte
	agentID         string
	orchestratorURL string
	now             func() time.Time
}

// NewStore returns the store for dataDir. atRestKey is the agent's cert.key;
// the file key is derived from it. Without a key the store refuses to read or
// write (ErrNoKey).
func NewStore(dataDir string, atRestKey []byte, agentID, orchestratorURL string) (*Store, error) {
	s := &Store{
		path:            filepath.Join(dataDir, Dir, FileName),
		agentID:         agentID,
		orchestratorURL: normalizeURL(orchestratorURL),
		now:             time.Now,
	}
	if len(atRestKey) == 0 {
		return s, nil
	}
	key, err := hkdf.Key(sha256.New, atRestKey, nil, keyInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("deriving the state key: %w", err)
	}
	s.key = key
	return s, nil
}

// Path is the state file.
func (s *Store) Path() string { return s.path }

// Save writes set as the last cleanly applied state with revision rev. The
// private keys of set.Certs and the certificate export inventory are left
// out. The file is replaced atomically and is 0600.
func (s *Store) Save(set proxymodel.IntentSet, rev string) error {
	if s.key == nil {
		return ErrNoKey
	}
	doc := State{
		FormatVersion:   FormatVersion,
		AgentID:         s.agentID,
		OrchestratorURL: s.orchestratorURL,
		Revision:        rev,
		SavedAt:         s.now().UTC(),
		Set:             withoutSecrets(set),
	}
	plain, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encoding the stored state: %w", err)
	}
	sealed, err := crypto.Encrypt(s.key, plain)
	if err != nil {
		return fmt.Errorf("encrypting the stored state: %w", err)
	}
	data := make([]byte, 0, len(magic)+1+len(sealed))
	data = append(data, magic...)
	data = append(data, byte(FormatVersion))
	data = append(data, sealed...)
	return writeAtomic(s.path, data)
}

// Load reads the state file. A missing file is ErrNoState; a file of another
// format, one that does not decrypt, and one written for another agent ID or
// orchestrator return ErrFormat, ErrDecrypt and ErrMismatch.
func (s *Store) Load() (*State, error) {
	if s.key == nil {
		return nil, ErrNoKey
	}
	data, err := readLimited(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	if len(data) < len(magic)+1 || !bytes.Equal(data[:len(magic)], magic) {
		return nil, ErrFormat
	}
	if int(data[len(magic)]) != FormatVersion {
		return nil, fmt.Errorf("%w (version %d, this agent reads %d)", ErrFormat, data[len(magic)], FormatVersion)
	}
	plain, err := crypto.Decrypt(s.key, data[len(magic)+1:])
	if err != nil {
		return nil, ErrDecrypt
	}
	var doc State
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if doc.FormatVersion != FormatVersion {
		return nil, ErrFormat
	}
	if doc.AgentID != s.agentID || normalizeURL(doc.OrchestratorURL) != s.orchestratorURL {
		return nil, ErrMismatch
	}
	return &doc, nil
}

// Remove deletes the state file. A missing file is not an error.
func (s *Store) Remove() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// withoutSecrets returns a copy of set that holds no private key: KeyPEM of
// every cert is emptied, and the export inventory (which the offline start
// does not use) is dropped.
func withoutSecrets(set proxymodel.IntentSet) proxymodel.IntentSet {
	out := set
	out.CertificateExports = nil
	if len(set.Certs) > 0 {
		out.Certs = make([]proxymodel.CertBundle, len(set.Certs))
		for i, c := range set.Certs {
			c.KeyPEM = ""
			out.Certs[i] = c
		}
	}
	return out
}

func normalizeURL(u string) string {
	return strings.TrimRight(strings.TrimSpace(u), "/")
}

func readLimited(path string) ([]byte, error) {
	return readLimitedMax(path, maxFileSize)
}

// readLimitedMax reads the regular file path if it is at most limit bytes.
func readLimitedMax(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

// writeAtomic writes data to path through a 0600 temp file in the same
// directory: write, fsync, rename, fsync of the directory. A crash leaves
// either the old or the new file, never a partial one.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("creating a temp file in %s: %w", dir, err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
