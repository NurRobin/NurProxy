// Package certstore writes centrally-issued TLS cert bundles to disk on the agent
// (§7). The orchestrator provisions certificates centrally (DNS-01 via lego) and
// pushes them down the agent-initiated stream; the agent's Proxy.InstallCerts
// delegates here to write the leaf+chain and the private key into the backend's
// cert directory, BEFORE the referencing config is applied (preflight ordering,
// §5).
//
// Private keys are sensitive, so they are encrypted at rest on the agent with the
// same AES-256-GCM primitive the orchestrator uses (invariant: keys never leave a
// host in plaintext). The leaf+chain is public and written as plain PEM so the
// proxy can read it directly. Writes are atomic (temp file + rename) so a crash
// mid-write never leaves a proxy referencing a half-written cert.
//
// This package is the testable core of InstallCerts: it takes a bundle plus a
// destination directory and an at-rest key, and produces files. No real proxy or
// network is needed to test it.
package certstore

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

const maxRecoveryPEMBytes = 1 << 20

type RuntimeKeyState string

const (
	RuntimeKeyNotApplicable RuntimeKeyState = "not_applicable"
	RuntimeKeyMissing       RuntimeKeyState = "missing"
	RuntimeKeyMismatch      RuntimeKeyState = "mismatch"
	RuntimeKeyValid         RuntimeKeyState = "valid"
)

type RecoveryInspection struct {
	Host            string
	CertPath        string
	SourceKeyPath   string
	RuntimeKeyPath  string
	BundlePresent   bool
	BundleValid     bool
	RuntimeKeyState RuntimeKeyState
}

type RecoveryWriteFunc func(path string, data []byte, mode os.FileMode) error

const (
	// certSuffix is appended to the sanitized host for the public leaf+chain file.
	certSuffix = ".crt"
	// keySuffix is appended for the at-rest-encrypted private key file. The ".enc"
	// marks that the contents are AES-256-GCM ciphertext, not plaintext PEM.
	keySuffix = ".key.enc"
	// keyPlainSuffix is used when no at-rest key is configured: a plaintext PEM key.
	keyPlainSuffix = ".key"
	// keyMaterializedSuffix is the decrypted plaintext key CertPaths materializes
	// next to the ciphertext so a proxy can read it (see CertPaths). It must be
	// deleted alongside the other artifacts on Remove — a lingering decrypted key
	// negates the at-rest encryption.
	keyMaterializedSuffix = ".key.plain"

	// dirMode is the cert directory's mode: owner-only (keys live here).
	dirMode = 0o700
	// certMode is the public cert's mode (world-readable is fine; it is public).
	certMode = 0o644
	// keyMode is the private key's mode: owner read/write only.
	keyMode = 0o600
)

// Bundle is a leaf certificate plus its private key (PEM) destined for disk. It
// mirrors the agent-side proxy.CertBundle but is decoupled so this package has no
// dependency on the proxy package (keeping the testable core import-light).
type Bundle struct {
	// Host is the FQDN the certificate covers; the file names derive from it.
	Host string
	// CertPEM is the leaf certificate plus chain (public).
	CertPEM []byte
	// KeyPEM is the private key (sensitive; encrypted at rest if a key is given).
	KeyPEM []byte
	// MaterializePlain also writes the decrypted private key to <host>.key.plain on
	// install, so a hand-written config can read it. Used for cert-only hosts that
	// have no rendered vhost to materialize it via CertPaths (§7). Otherwise the
	// plaintext key is materialized only transiently during a backend render.
	MaterializePlain bool
}

// InstalledPaths reports where a bundle's files landed, returned by Install so a
// backend can reference them in rendered config.
type InstalledPaths struct {
	// CertPath is the public leaf+chain file path.
	CertPath string
	// KeyPath is the private key file path (encrypted at rest unless Encrypted is
	// false).
	KeyPath string
	// Encrypted reports whether the key on disk is AES-256-GCM ciphertext (true) or
	// plaintext PEM (false, when no at-rest key was configured).
	Encrypted bool
	// Changed reports whether Install wrote anything. An identical bundle
	// already on disk is left alone.
	Changed bool
}

// Store writes cert bundles into a directory, encrypting private keys at rest with
// the configured AES-256 key. A nil/empty encryptKey writes plaintext keys (the
// caller is expected to log a warning); this keeps the agent functional on hosts
// that have not provisioned an at-rest key rather than failing the whole apply.
type Store struct {
	dir        string
	encryptKey []byte

	// stampsMu guards stamps: per installed host, what its cert and key files
	// looked like right after Install, for Verify.
	stampsMu sync.Mutex
	stamps   map[string]hostStamp
}

// fileStamp is what stat says about a file: enough to notice that it was
// replaced, rewritten or removed without reading it.
type fileStamp struct {
	info os.FileInfo
}

func (a fileStamp) same(b fileStamp) bool {
	return os.SameFile(a.info, b.info) && a.info.Size() == b.info.Size() && a.info.ModTime().Equal(b.info.ModTime())
}

type hostStamp struct {
	cert, key fileStamp
	certPath  string
	keyPath   string
	// plain is the materialized key the proxy reads (<host>.key.plain),
	// stamped when it existed; plainPath is empty otherwise.
	plain     fileStamp
	plainPath string
}

// New constructs a Store rooted at dir. encryptKey is the agent-local AES-256 key
// for at-rest key encryption; pass nil to write plaintext keys.
func New(dir string, encryptKey []byte) *Store {
	return &Store{dir: dir, encryptKey: encryptKey}
}

// Dir returns the store's root directory.
func (s *Store) Dir() string { return s.dir }

// Install writes a single bundle to disk atomically and returns the resulting
// paths. The public cert is written as plain PEM; the private key is encrypted at
// rest when an at-rest key is configured. The cert directory is created with
// owner-only permissions if missing.
func (s *Store) Install(b Bundle) (InstalledPaths, error) {
	if b.Host == "" {
		return InstalledPaths{}, fmt.Errorf("certstore: bundle has no host")
	}
	if len(b.CertPEM) == 0 {
		return InstalledPaths{}, fmt.Errorf("certstore: bundle %q has empty cert", b.Host)
	}
	if len(b.KeyPEM) == 0 {
		return InstalledPaths{}, fmt.Errorf("certstore: bundle %q has empty key", b.Host)
	}
	if s.dir == "" {
		return InstalledPaths{}, fmt.Errorf("certstore: no cert directory configured")
	}

	if err := os.MkdirAll(s.dir, dirMode); err != nil {
		return InstalledPaths{}, fmt.Errorf("certstore: creating cert dir %q: %w", s.dir, err)
	}

	base := SanitizeHost(b.Host)
	certPath := filepath.Join(s.dir, base+certSuffix)

	encrypted := len(s.encryptKey) > 0
	keyName := base + keyPlainSuffix
	if encrypted {
		keyName = base + keySuffix
	}
	keyPath := filepath.Join(s.dir, keyName)
	changed := false

	// The cert is public: compare bytes. The key is encrypted with a fresh
	// nonce each time, so the stored one is decrypted and compared in
	// constant time; nothing derived from the plaintext is kept on disk.
	if !sameFile(certPath, b.CertPEM, certMode, false) {
		if err := writeAtomic(certPath, b.CertPEM, certMode); err != nil {
			return InstalledPaths{}, fmt.Errorf("certstore: writing cert for %q: %w", b.Host, err)
		}
		changed = true
	}
	if !s.sameKey(keyPath, b.KeyPEM) {
		keyBytes := b.KeyPEM
		if encrypted {
			ct, err := crypto.Encrypt(s.encryptKey, b.KeyPEM)
			if err != nil {
				return InstalledPaths{}, fmt.Errorf("certstore: encrypting key for %q: %w", b.Host, err)
			}
			keyBytes = ct
		}
		if err := writeAtomic(keyPath, keyBytes, keyMode); err != nil {
			return InstalledPaths{}, fmt.Errorf("certstore: writing key for %q: %w", b.Host, err)
		}
		changed = true
	}

	// Cert-only hosts (§7) have no rendered vhost to materialize the plaintext key,
	// so write it here on install — the operator's hand-written config reads it. The
	// documented stable path is <host>.key.plain regardless of at-rest encryption.
	// Independently of the flag, an ALREADY-materialized plaintext key is always
	// refreshed: some config on this host references it (raw vhost, cert-only), and
	// a stale copy after a re-issue means cert/key mismatch — which fails the whole
	// config test and blocks every apply on the agent.
	plainPath := filepath.Join(s.dir, base+keyMaterializedSuffix)
	refresh := b.MaterializePlain
	if !refresh {
		if _, err := os.Stat(plainPath); err == nil {
			refresh = true
		}
	}
	if refresh && !sameFile(plainPath, b.KeyPEM, keyMode, true) {
		if err := writeAtomic(plainPath, b.KeyPEM, keyMode); err != nil {
			return InstalledPaths{}, fmt.Errorf("certstore: materializing plaintext key for %q: %w", b.Host, err)
		}
		changed = true
	}

	s.stamp(b.Host, certPath, keyPath)
	return InstalledPaths{CertPath: certPath, KeyPath: keyPath, Encrypted: encrypted, Changed: changed}, nil
}

// sameKey reports whether the key stored at path is keyPEM.
func (s *Store) sameKey(path string, keyPEM []byte) bool {
	if len(s.encryptKey) == 0 {
		return sameFile(path, keyPEM, keyMode, true)
	}
	if !modeIs(path, keyMode) {
		return false
	}
	ct, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	pt, err := crypto.Decrypt(s.encryptKey, ct)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(pt, keyPEM) == 1
}

// sameFile reports whether path is a regular file with mode holding exactly
// want. secret compares in constant time.
func sameFile(path string, want []byte, mode os.FileMode, secret bool) bool {
	if !modeIs(path, mode) {
		return false
	}
	have, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	if secret {
		return subtle.ConstantTimeCompare(have, want) == 1
	}
	return bytes.Equal(have, want)
}

func modeIs(path string, mode os.FileMode) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm() == mode
}

func statFile(path string) (fileStamp, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fileStamp{}, false
	}
	return fileStamp{info: info}, true
}

// stamp records what host's files look like now, for Verify: the cert, the
// stored key and, when it exists, the materialized key a proxy loads.
func (s *Store) stamp(host, certPath, keyPath string) {
	cert, okCert := statFile(certPath)
	key, okKey := statFile(keyPath)
	st := hostStamp{cert: cert, key: key, certPath: certPath, keyPath: keyPath}
	if plainPath := filepath.Join(s.dir, SanitizeHost(host)+keyMaterializedSuffix); plainPath != keyPath {
		if plain, ok := statFile(plainPath); ok {
			st.plain, st.plainPath = plain, plainPath
		}
	}
	s.stampsMu.Lock()
	defer s.stampsMu.Unlock()
	if !okCert || !okKey {
		delete(s.stamps, host)
		return
	}
	if s.stamps == nil {
		s.stamps = map[string]hostStamp{}
	}
	s.stamps[host] = st
}

// Stamp records what the cert and key files of hosts look like now, for
// Verify. Another Store on the same directory may have written them (each
// file backend holds its own Store). A host whose files cannot be stat'ed is
// not stamped and so never reported.
func (s *Store) Stamp(hosts []string) {
	encrypted := len(s.encryptKey) > 0
	for _, h := range hosts {
		base := SanitizeHost(h)
		keyName := base + keyPlainSuffix
		if encrypted {
			keyName = base + keySuffix
		}
		s.stamp(h, filepath.Join(s.dir, base+certSuffix), filepath.Join(s.dir, keyName))
	}
}

// Verify reports, sorted, the hosts among hosts whose cert or key file, or
// the materialized key a proxy loads when it was there at the stamp, is
// missing or changed since this store last installed or stamped it. It only stats the
// files. A host not installed or stamped through this Store is not checked.
func (s *Store) Verify(hosts []string) []string {
	s.stampsMu.Lock()
	want := make(map[string]hostStamp, len(hosts))
	for _, h := range hosts {
		if st, ok := s.stamps[h]; ok {
			want[h] = st
		}
	}
	s.stampsMu.Unlock()
	var bad []string
	for h, st := range want {
		cert, okCert := statFile(st.certPath)
		key, okKey := statFile(st.keyPath)
		if !okCert || !okKey || !cert.same(st.cert) || !key.same(st.key) {
			bad = append(bad, h)
			continue
		}
		if st.plainPath != "" {
			if plain, ok := statFile(st.plainPath); !ok || !plain.same(st.plain) {
				bad = append(bad, h)
			}
		}
	}
	slices.Sort(bad)
	return bad
}

// forget drops host's stamp after its files were removed.
func (s *Store) forget(host string) {
	s.stampsMu.Lock()
	delete(s.stamps, host)
	s.stampsMu.Unlock()
}

func (s *Store) InstallRecoveryBundle(b Bundle, write RecoveryWriteFunc) error {
	if _, err := tls.X509KeyPair(b.CertPEM, b.KeyPEM); err != nil {
		return fmt.Errorf("certstore: recovery bundle for %q is not a matching certificate/key pair", b.Host)
	}
	if write == nil {
		return fmt.Errorf("certstore: recovery writer unavailable")
	}
	paths := s.recoveryPaths(b.Host)
	keyBytes := b.KeyPEM
	if len(s.encryptKey) > 0 {
		var err error
		keyBytes, err = crypto.Encrypt(s.encryptKey, b.KeyPEM)
		if err != nil {
			return fmt.Errorf("certstore: encrypting recovery key for %q: %w", b.Host, err)
		}
	}
	if err := write(paths.CertPath, b.CertPEM, certMode); err != nil {
		return fmt.Errorf("certstore: writing recovery cert for %q: %w", b.Host, err)
	}
	if err := write(paths.SourceKeyPath, keyBytes, keyMode); err != nil {
		return fmt.Errorf("certstore: writing recovery key for %q: %w", b.Host, err)
	}
	if len(s.encryptKey) > 0 && b.MaterializePlain {
		if err := write(paths.RuntimeKeyPath, b.KeyPEM, keyMode); err != nil {
			return fmt.Errorf("certstore: materializing recovery key for %q: %w", b.Host, err)
		}
	}
	return nil
}

// ReadKey reads back a host's private key, decrypting it if it was stored
// encrypted at rest. It is the inverse of Install for the key half, used by
// backends that must hand the proxy plaintext key material (e.g. feeding Caddy's
// admin API) without leaving plaintext on disk.
func (s *Store) ReadKey(host string) ([]byte, error) {
	base := SanitizeHost(host)
	if len(s.encryptKey) > 0 {
		ct, err := os.ReadFile(filepath.Join(s.dir, base+keySuffix))
		if err != nil {
			return nil, fmt.Errorf("certstore: reading encrypted key for %q: %w", host, err)
		}
		pt, err := crypto.Decrypt(s.encryptKey, ct)
		if err != nil {
			return nil, fmt.Errorf("certstore: decrypting key for %q: %w", host, err)
		}
		return pt, nil
	}
	pt, err := os.ReadFile(filepath.Join(s.dir, base+keyPlainSuffix))
	if err != nil {
		return nil, fmt.Errorf("certstore: reading key for %q: %w", host, err)
	}
	return pt, nil
}

// ProxyPaths reports the file paths a proxy must reference to serve a host's
// provided cert: the public leaf+chain and a PLAINTEXT private key the proxy can
// read directly. When keys are encrypted at rest, the plaintext key does not
// exist as a stored artifact; CertPaths materializes it on demand.
type ProxyPaths struct {
	// CertPath is the public leaf+chain PEM file (always plaintext on disk).
	CertPath string
	// KeyPath is a plaintext private-key PEM file the proxy can load. When at-rest
	// encryption is configured, this is a decrypted copy materialized next to the
	// ciphertext (mode 0600); otherwise it is the stored plaintext key itself.
	KeyPath string
}

// CertPaths returns the cert and a proxy-readable plaintext key path for a host
// (§7, built-in Caddy on provided certs). Built-in Caddy loads cert/key files via
// its tls app, but the key is stored encrypted at rest; this decrypts it into a
// sibling plaintext file (mode 0600, atomic write) and returns that path so Caddy
// can read it. When no at-rest key is configured the stored key is already
// plaintext and is returned as-is.
//
// The cert file must already exist (written by Install); a missing cert is an
// error so the caller withholds the load_files entry rather than pointing Caddy
// at a missing file.
func (s *Store) CertPaths(host string) (ProxyPaths, error) {
	if host == "" {
		return ProxyPaths{}, fmt.Errorf("certstore: empty host")
	}
	base := SanitizeHost(host)
	certPath := filepath.Join(s.dir, base+certSuffix)
	if _, err := os.Stat(certPath); err != nil {
		return ProxyPaths{}, fmt.Errorf("certstore: cert for %q not found: %w", host, err)
	}

	if len(s.encryptKey) == 0 {
		// Stored key is already plaintext PEM.
		return ProxyPaths{CertPath: certPath, KeyPath: filepath.Join(s.dir, base+keyPlainSuffix)}, nil
	}

	// Decrypt the at-rest key into a sibling plaintext file the proxy can read.
	plain, err := s.ReadKey(host)
	if err != nil {
		return ProxyPaths{}, err
	}
	plainPath := filepath.Join(s.dir, base+keyMaterializedSuffix)
	if !sameFile(plainPath, plain, keyMode, true) {
		if err := writeAtomic(plainPath, plain, keyMode); err != nil {
			return ProxyPaths{}, fmt.Errorf("certstore: materializing plaintext key for %q: %w", host, err)
		}
	}
	return ProxyPaths{CertPath: certPath, KeyPath: plainPath}, nil
}

func (s *Store) InspectRecovery(host string) (RecoveryInspection, error) {
	inspection := s.recoveryPaths(host)
	certPEM, certPresent, err := readRegularBounded(inspection.CertPath, maxRecoveryPEMBytes)
	if err != nil {
		return inspection, fmt.Errorf("certstore: inspecting certificate for %q: %w", host, err)
	}
	onDiskKey, keyPresent, err := readRegularBounded(inspection.SourceKeyPath, maxRecoveryPEMBytes)
	if err != nil {
		return inspection, fmt.Errorf("certstore: inspecting source key for %q: %w", host, err)
	}
	inspection.BundlePresent = certPresent && keyPresent
	if !inspection.BundlePresent {
		return inspection, nil
	}
	keyPEM := onDiskKey
	if len(s.encryptKey) > 0 {
		keyPEM, err = crypto.Decrypt(s.encryptKey, onDiskKey)
		if err != nil {
			return inspection, nil
		}
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return inspection, nil
	}
	inspection.BundleValid = true
	if len(s.encryptKey) == 0 {
		inspection.RuntimeKeyState = RuntimeKeyValid
		return inspection, nil
	}
	runtimeKey, present, err := readRegularBounded(inspection.RuntimeKeyPath, maxRecoveryPEMBytes)
	if err != nil {
		return inspection, fmt.Errorf("certstore: inspecting runtime key for %q: %w", host, err)
	}
	if !present {
		inspection.RuntimeKeyState = RuntimeKeyMissing
		return inspection, nil
	}
	if _, err := tls.X509KeyPair(certPEM, runtimeKey); err != nil {
		inspection.RuntimeKeyState = RuntimeKeyMismatch
		return inspection, nil
	}
	inspection.RuntimeKeyState = RuntimeKeyValid
	return inspection, nil
}

func (s *Store) RefreshRuntimeKey(host string, write RecoveryWriteFunc) error {
	inspection := s.recoveryPaths(host)
	certPEM, certPresent, err := readRegularBounded(inspection.CertPath, maxRecoveryPEMBytes)
	if err != nil || !certPresent {
		return fmt.Errorf("certstore: recovery certificate unavailable for %q", host)
	}
	keyPEM, keyPresent, err := s.readRecoverySourceKey(inspection.SourceKeyPath)
	if err != nil || !keyPresent {
		return fmt.Errorf("certstore: recovery source key unavailable for %q", host)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("certstore: recovery bundle mismatch for %q", host)
	}
	if len(s.encryptKey) == 0 {
		return nil
	}
	if write == nil {
		return fmt.Errorf("certstore: recovery writer unavailable")
	}
	if err := write(inspection.RuntimeKeyPath, keyPEM, keyMode); err != nil {
		return fmt.Errorf("certstore: refreshing runtime key for %q: %w", host, err)
	}
	return nil
}

func (s *Store) recoveryPaths(host string) RecoveryInspection {
	base := SanitizeHost(host)
	dir := s.dir
	if canonical, err := filepath.EvalSymlinks(dir); err == nil {
		dir = canonical
	}
	sourceSuffix := keyPlainSuffix
	runtimeSuffix := keyPlainSuffix
	state := RuntimeKeyNotApplicable
	if len(s.encryptKey) > 0 {
		sourceSuffix = keySuffix
		runtimeSuffix = keyMaterializedSuffix
		state = RuntimeKeyMissing
	}
	return RecoveryInspection{
		Host: host, CertPath: filepath.Join(dir, base+certSuffix),
		SourceKeyPath: filepath.Join(dir, base+sourceSuffix), RuntimeKeyPath: filepath.Join(dir, base+runtimeSuffix),
		RuntimeKeyState: state,
	}
}

func (s *Store) RecoveryPaths(host string) RecoveryInspection {
	return s.recoveryPaths(host)
}

func (s *Store) AllRecoveryPaths(host string) []string {
	base := SanitizeHost(host)
	dir := s.dir
	if canonical, err := filepath.EvalSymlinks(dir); err == nil {
		dir = canonical
	}
	return []string{
		filepath.Join(dir, base+certSuffix), filepath.Join(dir, base+keySuffix),
		filepath.Join(dir, base+keyPlainSuffix), filepath.Join(dir, base+keyMaterializedSuffix),
	}
}

func (s *Store) readRecoverySourceKey(path string) ([]byte, bool, error) {
	onDisk, present, err := readRegularBounded(path, maxRecoveryPEMBytes)
	if err != nil || !present || len(s.encryptKey) == 0 {
		return onDisk, present, err
	}
	plain, err := crypto.Decrypt(s.encryptKey, onDisk)
	if err != nil {
		return nil, true, err
	}
	return plain, true, nil
}

func readRegularBounded(path string, maxBytes int64) ([]byte, bool, error) {
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !before.Mode().IsRegular() {
		return nil, true, fmt.Errorf("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, true, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		_ = file.Close()
		return nil, true, fmt.Errorf("file identity changed while opening")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, true, readErr
	}
	if closeErr != nil {
		return nil, true, closeErr
	}
	if int64(len(data)) > maxBytes {
		return nil, true, fmt.Errorf("file exceeds recovery size limit")
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(opened, after) || opened.Size() != after.Size() || opened.ModTime() != after.ModTime() {
		return nil, true, fmt.Errorf("file identity changed while reading")
	}
	return data, true, nil
}

// Remove deletes every on-disk artifact for a host: the public leaf+chain
// (.crt), the at-rest-encrypted key (.key.enc), the plaintext key written when
// no at-rest key is configured (.key), and the decrypted key CertPaths
// materializes for the proxy (.key.plain). It is the inverse of Install plus
// CertPaths, called when a domain/route is removed so a decrypted private key
// never outlives its cert (a lingering .key.plain would negate the at-rest
// encryption). A missing file is not an error — Remove is a no-op when nothing
// was ever installed and is safe to call repeatedly (idempotent). Any
// unexpected unlink error is returned (after attempting the rest) so the caller
// can surface a key that could not be scrubbed.
func (s *Store) Remove(host string) error {
	if host == "" {
		return fmt.Errorf("certstore: empty host")
	}
	if s.dir == "" {
		return nil
	}
	s.forget(host)
	base := SanitizeHost(host)
	var firstErr error
	for _, suffix := range []string{certSuffix, keySuffix, keyPlainSuffix, keyMaterializedSuffix} {
		path := filepath.Join(s.dir, base+suffix)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("certstore: removing %q: %w", path, err)
		}
	}
	return firstErr
}

// Prune removes every cert-store entry whose host is NOT in keepHosts. It scrubs
// certs for deleted hosts that have no vhost to drive removal — notably a
// cert-only host (§7). keepHosts are raw FQDNs, sanitized here for comparison
// against the on-disk file bases. Returns the number of hosts removed. A nil
// store dir or missing directory is a no-op.
func (s *Store) Prune(keepHosts []string) (int, error) {
	if s.dir == "" {
		return 0, nil
	}
	keep := make(map[string]struct{}, len(keepHosts))
	for _, h := range keepHosts {
		keep[SanitizeHost(h)] = struct{}{}
	}
	s.stampsMu.Lock()
	for h := range s.stamps {
		if _, ok := keep[SanitizeHost(h)]; !ok {
			delete(s.stamps, h)
		}
	}
	s.stampsMu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("certstore: reading dir %q: %w", s.dir, err)
	}
	removed := 0
	var firstErr error
	for _, e := range entries {
		// A host is present iff its public leaf file exists; key sidecars are removed
		// alongside it, so keying on the .crt avoids double-counting.
		if e.IsDir() || !strings.HasSuffix(e.Name(), certSuffix) {
			continue
		}
		base := strings.TrimSuffix(e.Name(), certSuffix)
		if _, ok := keep[base]; ok {
			continue
		}
		for _, suffix := range []string{certSuffix, keySuffix, keyPlainSuffix, keyMaterializedSuffix} {
			if err := os.Remove(filepath.Join(s.dir, base+suffix)); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = fmt.Errorf("certstore: pruning %q: %w", base+suffix, err)
			}
		}
		removed++
	}
	return removed, firstErr
}

// SanitizeHost turns an FQDN into a safe file-name base, mapping a leading
// wildcard label "*." to "_wildcard." and dropping any path separators so a
// crafted host can never escape the cert directory.
func SanitizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.ReplaceAll(h, "*.", "_wildcard.")
	h = strings.ReplaceAll(h, "/", "_")
	h = strings.ReplaceAll(h, "\\", "_")
	h = strings.ReplaceAll(h, "..", "_")
	return h
}

// writeAtomic writes data to a temp file in the same directory then renames it
// into place, so a reader never observes a partial file (the rename is atomic on
// the same filesystem). The temp file is removed on any failure.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-cert-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
