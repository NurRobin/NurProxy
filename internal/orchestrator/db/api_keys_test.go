package db

import (
	"context"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/auth"
)

func TestMigrateNamedAPIKeys(t *testing.T) {
	tests := []struct {
		name     string
		stored   string // admin_api_key before the migration
		wantHash string // "" = no default key afterwards
	}{
		{"no key", "", ""},
		{"hashed key", auth.HashToken("np_ak_abc"), auth.HashToken("np_ak_abc")},
		{"legacy plaintext key", "np_ak_plain", auth.HashToken("np_ak_plain")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			ctx := context.Background()
			if _, err := d.sql.Exec("DROP TABLE api_keys"); err != nil {
				t.Fatal(err)
			}
			if tt.stored != "" {
				if err := d.SetSetting("admin_api_key", tt.stored); err != nil {
					t.Fatal(err)
				}
				if err := d.SetSetting("admin_api_key_hint", "np_a…abcd"); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := d.sql.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := migrateNamedAPIKeys(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if v, _ := d.GetSetting("admin_api_key"); v != "" {
				t.Fatalf("old setting kept: %q", v)
			}
			var hash, hint string
			err = d.read.QueryRow("SELECT key_hash, hint FROM api_keys WHERE name = 'default'").Scan(&hash, &hint)
			if tt.wantHash == "" {
				if err == nil {
					t.Fatal("default key created from nothing")
				}
				return
			}
			if err != nil || hash != tt.wantHash || hint != "np_a…abcd" {
				t.Fatalf("default key = %q %q (%v), want %q", hash, hint, err, tt.wantHash)
			}
		})
	}
}

func TestAPIKeys_CRUD(t *testing.T) {
	d := testDB(t)
	if _, err := d.CreateAPIKey("ci", auth.HashToken("np_ak_ci"), "np_a…_ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAPIKey("ci", auth.HashToken("np_ak_other"), ""); err != ErrAPIKeyNameTaken {
		t.Fatalf("duplicate name err = %v", err)
	}
	k, err := d.MatchAPIKey("np_ak_ci")
	if err != nil || k.Name != "ci" {
		t.Fatalf("match = %v %v", k, err)
	}
	if _, err := d.MatchAPIKey(auth.HashToken("np_ak_ci")); err != ErrAPIKeyNotFound {
		t.Fatalf("digest matched as a key: %v", err)
	}
	rotated, err := d.ReplaceAPIKey("ci", auth.HashToken("np_ak_new"), "")
	if err != nil || rotated.ID != k.ID {
		t.Fatalf("replace = %v %v", rotated, err)
	}
	if _, err := d.MatchAPIKey("np_ak_ci"); err != ErrAPIKeyNotFound {
		t.Fatal("old secret still works after rotation")
	}
	if _, err := d.DeleteAPIKey(k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteAPIKey(k.ID); err != ErrAPIKeyNotFound {
		t.Fatalf("second delete err = %v", err)
	}
}
