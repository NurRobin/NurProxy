package db

import (
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

// The in-memory shortcut must give the same schema and seed rows as running
// the migrations on a new file, and databases must not share data.
func TestInMemoryTemplateMatchesMigratedFile(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	file, err := Open(filepath.Join(t.TempDir(), "nurproxy.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	mem, other := testDB(t), testDB(t)

	dump := func(d *DB) []string {
		t.Helper()
		var out []string
		for _, q := range []string{
			"SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master ORDER BY type, name",
			"SELECT 'version ' || version FROM schema_version ORDER BY version",
			"SELECT 'setting ' || key || '=' || value FROM settings ORDER BY key",
			"SELECT 'foreign_keys ' || foreign_keys FROM pragma_foreign_keys",
		} {
			rows, err := d.sql.Query(q)
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				out = append(out, line)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
		}
		return out
	}
	want, got := dump(file), dump(mem)
	if len(got) != len(want) {
		t.Fatalf("in-memory database has %d entries, a migrated file %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d:\n memory %s\n file   %s", i, got[i], want[i])
		}
	}

	if err := mem.SetSetting("template_probe", "1"); err != nil {
		t.Fatal(err)
	}
	if v, _ := other.GetSetting("template_probe"); v != "" {
		t.Fatalf("a second in-memory database sees %q from the first", v)
	}
}
