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
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TunnelFormatVersion is the layout of the tunnel file this build writes and
// reads. A file with another version is ignored: the connector then waits
// for the orchestrator's assignment.
const TunnelFormatVersion = 1

const (
	// TunnelFileName is the tunnel assignment file inside Dir.
	TunnelFileName = "tunnel.bin"
	// tunnelKeyInfo gives the tunnel file its own key, derived from cert.key
	// like the state file's but not the same.
	tunnelKeyInfo = "nurproxy-agent tunnel assignment"
	// maxTunnelFileSize bounds what LoadTunnel reads; an assignment is a few
	// hundred bytes.
	maxTunnelFileSize = 64 << 10
)

var tunnelMagic = []byte("NPTA")

// TunnelState is the stored tunnel assignment, connector token included.
type TunnelState struct {
	FormatVersion   int                     `json:"format_version"`
	AgentID         string                  `json:"agent_id"`
	OrchestratorURL string                  `json:"orchestrator_url"`
	SavedAt         time.Time               `json:"saved_at"`
	Assignment      models.TunnelAssignment `json:"assignment"`
}

// TunnelStore keeps the tunnel assignment of one agent, so the connector
// starts again after a restart without the orchestrator. The connector token
// in it can run the tunnel, so the file is encrypted and authenticated with a
// key derived from cert.key, and 0600.
type TunnelStore struct {
	path            string
	key             []byte
	agentID         string
	orchestratorURL string
	now             func() time.Time
}

// NewTunnelStore returns the tunnel store for dataDir. Without an at-rest key
// it refuses to read or write (ErrNoKey).
func NewTunnelStore(dataDir string, atRestKey []byte, agentID, orchestratorURL string) (*TunnelStore, error) {
	s := &TunnelStore{
		path:            filepath.Join(dataDir, Dir, TunnelFileName),
		agentID:         agentID,
		orchestratorURL: normalizeURL(orchestratorURL),
		now:             time.Now,
	}
	if len(atRestKey) == 0 {
		return s, nil
	}
	key, err := hkdf.Key(sha256.New, atRestKey, nil, tunnelKeyInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("deriving the tunnel key: %w", err)
	}
	s.key = key
	return s, nil
}

// Path is the tunnel file.
func (s *TunnelStore) Path() string { return s.path }

// SaveTunnel writes a as the current assignment, atomically and 0600.
func (s *TunnelStore) SaveTunnel(a models.TunnelAssignment) error {
	if s.key == nil {
		return ErrNoKey
	}
	plain, err := json.Marshal(TunnelState{
		FormatVersion:   TunnelFormatVersion,
		AgentID:         s.agentID,
		OrchestratorURL: s.orchestratorURL,
		SavedAt:         s.now().UTC(),
		Assignment:      a,
	})
	if err != nil {
		return fmt.Errorf("encoding the tunnel assignment: %w", err)
	}
	sealed, err := crypto.Encrypt(s.key, plain)
	if err != nil {
		return fmt.Errorf("encrypting the tunnel assignment: %w", err)
	}
	data := make([]byte, 0, len(tunnelMagic)+1+len(sealed))
	data = append(data, tunnelMagic...)
	data = append(data, byte(TunnelFormatVersion))
	data = append(data, sealed...)
	return writeAtomic(s.path, data)
}

// LoadTunnel reads the tunnel file, with the errors of Store.Load.
func (s *TunnelStore) LoadTunnel() (*TunnelState, error) {
	if s.key == nil {
		return nil, ErrNoKey
	}
	data, err := readLimitedMax(s.path, maxTunnelFileSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	if len(data) < len(tunnelMagic)+1 || !bytes.Equal(data[:len(tunnelMagic)], tunnelMagic) {
		return nil, ErrFormat
	}
	if int(data[len(tunnelMagic)]) != TunnelFormatVersion {
		return nil, fmt.Errorf("%w (version %d, this agent reads %d)", ErrFormat, data[len(tunnelMagic)], TunnelFormatVersion)
	}
	plain, err := crypto.Decrypt(s.key, data[len(tunnelMagic)+1:])
	if err != nil {
		return nil, ErrDecrypt
	}
	var doc TunnelState
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if doc.FormatVersion != TunnelFormatVersion || doc.Assignment.Type == "" {
		return nil, ErrFormat
	}
	if doc.AgentID != s.agentID || normalizeURL(doc.OrchestratorURL) != s.orchestratorURL {
		return nil, ErrMismatch
	}
	return &doc, nil
}

// RemoveTunnel deletes the tunnel file. A missing file is not an error.
func (s *TunnelStore) RemoveTunnel() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
