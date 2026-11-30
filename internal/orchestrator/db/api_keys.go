package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/auth"
)

// DefaultAPIKeyName is the key the legacy single-key endpoint (/api/v1/api-key)
// manages, and the name the pre-existing admin key got when keys became named.
const DefaultAPIKeyName = "default"

// ErrAPIKeyNotFound is returned when no key has the given id or name.
var ErrAPIKeyNotFound = errors.New("api key not found")

// ErrAPIKeyNameTaken is returned when a key with that name already exists.
var ErrAPIKeyNameTaken = errors.New("api key name taken")

// APIKey is one named admin API key. Only the SHA-256 of the key is stored;
// Hint is the "np_a…wxyz" preview captured when the key was generated.
type APIKey struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Hint       string     `json:"hint"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

func scanAPIKey(sc interface{ Scan(dest ...any) error }) (*APIKey, error) {
	var k APIKey
	var created string
	var lastUsed sql.NullString
	if err := sc.Scan(&k.ID, &k.Name, &k.Hint, &created, &lastUsed); err != nil {
		return nil, err
	}
	k.CreatedAt, _ = time.Parse(time.RFC3339, created)
	if lastUsed.Valid && lastUsed.String != "" {
		if t, err := time.Parse(time.RFC3339, lastUsed.String); err == nil {
			k.LastUsedAt = &t
		}
	}
	return &k, nil
}

const apiKeyColumns = "id, name, hint, created_at, last_used_at"

// adoptLegacyAPIKey moves a key that something wrote to the old
// admin_api_key setting after migration 45 (older tooling, tests seeding the
// setting) into the table as "default", so there is one place keys live.
func (d *DB) adoptLegacyAPIKey() {
	stored, err := d.GetSetting("admin_api_key")
	if err != nil || stored == "" {
		return
	}
	hash := stored
	if strings.HasPrefix(stored, "np_ak_") {
		hash = auth.HashToken(stored)
	}
	hint, _ := d.GetSetting("admin_api_key_hint")
	if _, err := d.ReplaceAPIKey(DefaultAPIKeyName, hash, hint); err != nil {
		return
	}
	_, _ = d.sql.Exec("DELETE FROM settings WHERE key IN ('admin_api_key', 'admin_api_key_hint')")
}

// ListAPIKeys returns every active key, oldest first.
func (d *DB) ListAPIKeys() ([]APIKey, error) {
	d.adoptLegacyAPIKey()
	rows, err := d.read.Query("SELECT " + apiKeyColumns + " FROM api_keys ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("listing api keys: %w", err)
	}
	defer rows.Close()
	out := []APIKey{}
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning api key: %w", err)
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

// GetAPIKeyByName returns the key with that name, or ErrAPIKeyNotFound.
func (d *DB) GetAPIKeyByName(name string) (*APIKey, error) {
	d.adoptLegacyAPIKey()
	return d.getAPIKeyByName(name)
}

func (d *DB) getAPIKeyByName(name string) (*APIKey, error) {
	k, err := scanAPIKey(d.read.QueryRow("SELECT "+apiKeyColumns+" FROM api_keys WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading api key: %w", err)
	}
	return k, nil
}

// CreateAPIKey stores a new named key by its hash. A duplicate name returns
// ErrAPIKeyNameTaken.
func (d *DB) CreateAPIKey(name, keyHash, hint string) (*APIKey, error) {
	defer d.flushCritical("api key")
	now := time.Now().UTC().Truncate(time.Second)
	res, err := d.sql.Exec(
		"INSERT INTO api_keys (name, key_hash, hint, created_at) VALUES (?, ?, ?, ?)",
		name, keyHash, hint, now.Format(time.RFC3339))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: api_keys.name") {
			return nil, ErrAPIKeyNameTaken
		}
		return nil, fmt.Errorf("creating api key: %w", err)
	}
	id, _ := res.LastInsertId()
	return &APIKey{ID: id, Name: name, Hint: hint, CreatedAt: now}, nil
}

// ReplaceAPIKey creates the named key or gives it a new secret (rotation): the
// old secret stops working at once, created_at restarts and last use clears.
func (d *DB) ReplaceAPIKey(name, keyHash, hint string) (*APIKey, error) {
	defer d.flushCritical("api key")
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := d.sql.Exec(`
		INSERT INTO api_keys (name, key_hash, hint, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET key_hash = excluded.key_hash, hint = excluded.hint,
			created_at = excluded.created_at, last_used_at = NULL`,
		name, keyHash, hint, now.Format(time.RFC3339)); err != nil {
		return nil, fmt.Errorf("replacing api key: %w", err)
	}
	return d.getAPIKeyByName(name)
}

// DeleteAPIKey revokes the key with that id and returns what it was.
func (d *DB) DeleteAPIKey(id int64) (*APIKey, error) {
	defer d.flushCritical("api key")
	k, err := scanAPIKey(d.sql.QueryRow("DELETE FROM api_keys WHERE id = ? RETURNING "+apiKeyColumns, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("deleting api key: %w", err)
	}
	return k, nil
}

// MatchAPIKey returns the active key a presented bearer token belongs to, or
// ErrAPIKeyNotFound. Lookup is by the token's SHA-256, so the stored digest
// itself is never a usable credential.
func (d *DB) MatchAPIKey(token string) (*APIKey, error) {
	if token == "" {
		return nil, ErrAPIKeyNotFound
	}
	d.adoptLegacyAPIKey()
	k, err := scanAPIKey(d.read.QueryRow("SELECT "+apiKeyColumns+" FROM api_keys WHERE key_hash = ?", auth.HashToken(token)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("matching api key: %w", err)
	}
	return k, nil
}

// HasAPIKeys reports whether at least one key exists.
func (d *DB) HasAPIKeys() (bool, error) {
	d.adoptLegacyAPIKey()
	var n int
	if err := d.read.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&n); err != nil {
		return false, fmt.Errorf("counting api keys: %w", err)
	}
	return n > 0, nil
}

// TouchAPIKey records that a key was just used.
func (d *DB) TouchAPIKey(id int64, at time.Time) error {
	_, err := d.sql.Exec("UPDATE api_keys SET last_used_at = ? WHERE id = ?",
		at.UTC().Truncate(time.Second).Format(time.RFC3339), id)
	return err
}

// DataDir returns the directory holding the database file, which is the
// orchestrator's data directory. Empty for an in-memory database.
func (d *DB) DataDir() string {
	rows, err := d.read.Query("PRAGMA database_list")
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return ""
		}
		if name == "main" && file != "" {
			return filepath.Dir(file)
		}
	}
	return ""
}

// migrationNamedAPIKeys is the placeholder text of the migration that moves
// the single admin API key into the named api_keys table.
const migrationNamedAPIKeys = "-- migration 45: namedAPIKeys (Go)"

// migrateNamedAPIKeys creates api_keys and carries the existing admin key over
// as "default", so CLI, CI and MCP clients keep working. A legacy plaintext
// key (pre-hashing installs) is hashed on the way.
func migrateNamedAPIKeys(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS api_keys (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			name         TEXT NOT NULL UNIQUE,
			key_hash     TEXT NOT NULL UNIQUE,
			hint         TEXT NOT NULL DEFAULT '',
			created_at   TEXT NOT NULL,
			last_used_at TEXT
		)`); err != nil {
		return fmt.Errorf("creating api_keys: %w", err)
	}
	read := func(key string) string {
		var v string
		_ = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
		return v
	}
	stored := read("admin_api_key")
	if stored != "" {
		hash := stored
		if strings.HasPrefix(stored, "np_ak_") {
			hash = auth.HashToken(stored)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO api_keys (name, key_hash, hint, created_at) VALUES (?, ?, ?, ?)",
			DefaultAPIKeyName, hash, read("admin_api_key_hint"), time.Now().UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("carrying over the admin api key: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM settings WHERE key IN ('admin_api_key', 'admin_api_key_hint')"); err != nil {
		return fmt.Errorf("clearing the old api key setting: %w", err)
	}
	return nil
}
