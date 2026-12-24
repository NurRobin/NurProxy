// Package db provides the SQLite persistence layer for the orchestrator.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"

	_ "modernc.org/sqlite"
)

// DB wraps the SQLite connection pools and an encryption key for provider
// configs.
//
// SQLite (WAL) allows exactly one writer but any number of concurrent readers.
// We model that with two pools: a single-connection WRITER pool that serializes
// every mutation (so write-write races never hit the WAL lock), and a
// multi-connection READER pool for SELECTs that proceed in parallel. Without the
// split, the whole orchestrator — reconciler reads, every agent heartbeat/ACK,
// the dashboard — funnels through one connection, and a busy reconciler cycle
// (many per-domain reads interleaved with slow DNS/agent calls) starves agent
// heartbeats long enough that the agent's 15s client times out and reports the
// orchestrator as unreachable. Reads MUST go through d.read; writes (and
// transactions) MUST go through d.sql.
type DB struct {
	sql       *sql.DB // writer pool: single connection, serializes all mutations
	read      *sql.DB // reader pool: concurrent SELECTs (WAL readers never block)
	cryptoKey []byte
	// auditNotify, when set, is called after every successful audit insert (the
	// notifier dispatcher's feed, #72). Must not block.
	auditNotify func(models.AuditLogEntry)
	// changeNotify, when set, hears of state the dashboard shows (changes.go).
	changeNotify func(topic, id string)
	// heartbeatFailures counts heartbeats that could not be stored.
	heartbeatFailures atomic.Uint64

	flushStop chan struct{} // nil when no flush loop runs (in-memory databases)
	flushDone chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// flushInterval bounds what a power loss can take: commits under
// synchronous=NORMAL reach the WAL without fsync, and the flush loop makes
// them durable at most this long afterwards.
var flushInterval = 10 * time.Second

// Open opens (or creates) a SQLite database at dbPath, enables recommended
// pragmas, and runs any pending schema migrations. cryptoKey is the AES-256
// key used to encrypt/decrypt provider configurations at rest.
func Open(dbPath string, cryptoKey []byte) (*DB, error) {
	return open(dbPath, cryptoKey, func(dsn string) (*sql.DB, error) { return sql.Open("sqlite", dsn) })
}

// open is Open with the way a connection pool is opened left to the caller,
// so OpenCounted can wrap the driver.
func open(dbPath string, cryptoKey []byte, openPool func(dsn string) (*sql.DB, error)) (*DB, error) {
	// Pragmas must ride the DSN so EVERY pooled connection gets them. busy_timeout
	// and foreign_keys are per-connection settings: running them once via Exec only
	// configures whichever connection happened to serve that statement, leaving the
	// rest of the pool with busy_timeout=0 — so any concurrent writer that doesn't
	// win the lock immediately returns SQLITE_BUSY ("database is locked") instead of
	// waiting. That surfaced as spurious 500s on domain create under load.
	//
	// synchronous=NORMAL drops the fsync from every commit. In WAL mode the
	// database stays consistent; a power loss (not a process crash) can only lose
	// the newest commits, which Flush and the flush loop bound to flushInterval.
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", dbPath)
	if err := initNewFile(dbPath, openPool); err != nil {
		return nil, err
	}
	sqlDB, err := openPool(dsn)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// SQLite allows only one writer at a time. Capping the pool at a single
	// connection serializes all access through it, which (combined with the DSN
	// pragmas above) removes write contention entirely — the orchestrator's load is
	// modest and correctness/latency-stability matters more than read parallelism
	// here. Without this, concurrent writers (API insert + reconciler status updates
	// + N cert-issuance goroutines) race on the WAL writer lock and intermittently
	// fail.
	sqlDB.SetMaxOpenConns(1)

	// Belt-and-suspenders: re-assert WAL on the (single) connection. journal_mode is
	// a persistent database property, so this is effectively idempotent.
	if _, err := sqlDB.Exec("PRAGMA journal_mode=WAL"); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("enabling WAL: %w", err)
	}

	// Reader pool: a SECOND handle to the same file, used only for SELECTs, with
	// several connections so reads run concurrently (WAL readers never block the
	// writer or each other) instead of queueing behind the single writer.
	//
	// Exception — an in-memory database (":memory:") lives inside ONE connection:
	// a separate pool would open its own, empty database and every read would fail
	// with "no such table". There is also no concurrency to win for an in-memory
	// DB (only tests use it). So in that case the reader shares the writer pool.
	readDB := sqlDB
	if !isInMemory(dbPath) {
		readDB, err = openPool(dsn)
		if err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("opening reader pool: %w", err)
		}
		readDB.SetMaxOpenConns(readPoolSize())
	}

	d := &DB{
		sql:       sqlDB,
		read:      readDB,
		cryptoKey: cryptoKey,
	}

	if isInMemory(dbPath) {
		if err := loadMigratedMemory(sqlDB); err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("loading the migrated in-memory database: %w", err)
		}
	}

	// Migrations are writes — run them on the writer before the reader pool serves
	// any query, so a fresh database's schema exists by the time reads arrive.
	if err := d.migrate(); err != nil {
		_ = d.Close() // best-effort cleanup; the migration error is what matters
		return nil, fmt.Errorf("running migrations: %w", err)
	}
	if err := d.Flush(); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("flushing migrations: %w", err)
	}

	if !isInMemory(dbPath) {
		d.flushStop = make(chan struct{})
		d.flushDone = make(chan struct{})
		go d.flushLoop()
	}
	return d, nil
}

// initNewFile gives a new, empty database file incremental auto_vacuum. It has
// to be set before journal_mode writes the file header, and only once: on an
// existing database the pragma writes the header, so as a per-connection DSN
// pragma every new pool connection would take the write lock. An existing
// database switches with its next VACUUM (VacuumIfSparse, nurproxy db vacuum).
func initNewFile(dbPath string, openPool func(dsn string) (*sql.DB, error)) error {
	if isInMemory(dbPath) {
		return nil
	}
	if info, err := os.Stat(dbPath); err == nil && info.Size() > 0 {
		return nil
	}
	conn, err := openPool(fmt.Sprintf("file:%s?_pragma=auto_vacuum(INCREMENTAL)&_pragma=journal_mode(WAL)", dbPath))
	if err != nil {
		return fmt.Errorf("creating database: %w", err)
	}
	defer conn.Close()
	if err := conn.Ping(); err != nil {
		return fmt.Errorf("creating database: %w", err)
	}
	return nil
}

// Flush makes every write committed so far durable. Under synchronous=NORMAL a
// commit lands in the WAL without fsync; a checkpoint fsyncs the WAL and then
// the database file, and one WAL fsync covers all earlier frames. A checkpoint
// with nothing new to copy issues no fsync, so calling it idle is cheap.
func (d *DB) Flush() error {
	var busy, walFrames, copied int
	if err := d.sql.QueryRow("PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &walFrames, &copied); err != nil {
		return fmt.Errorf("checkpointing WAL: %w", err)
	}
	if copied >= walFrames {
		return nil
	}
	// A reader on an older snapshot can stop PASSIVE from copying any frame, and
	// then SQLite skips the WAL fsync as well. FULL waits for such readers
	// (bounded by busy_timeout) and copies everything.
	if err := d.sql.QueryRow("PRAGMA wal_checkpoint(FULL)").Scan(&busy, &walFrames, &copied); err != nil {
		return fmt.Errorf("checkpointing WAL: %w", err)
	}
	if busy != 0 || copied < walFrames {
		return fmt.Errorf("checkpointing WAL: %d of %d frames copied", copied, walFrames)
	}
	return nil
}

// flushCritical is deferred by writes that must survive a power loss right
// away: secrets, credentials, issued certificates. A failure is only logged:
// the write itself is committed, and the flush loop retries.
//
// It must be deferred before the function opens a transaction, so it runs after
// the transaction released the single writer connection.
func (d *DB) flushCritical(what string) {
	if err := d.Flush(); err != nil {
		log.Printf("db: flushing %s: %v", what, err)
	}
}

func (d *DB) flushLoop() {
	defer close(d.flushDone)
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-d.flushStop:
			return
		case <-t.C:
			if err := d.Flush(); err != nil {
				log.Printf("db: periodic flush: %v", err)
			}
		}
	}
}

// isInMemory reports whether dbPath addresses a SQLite in-memory database, which
// cannot be shared across separate connection pools.
func isInMemory(dbPath string) bool {
	return dbPath == ":memory:" ||
		strings.Contains(dbPath, ":memory:") ||
		strings.Contains(dbPath, "mode=memory")
}

// readPoolSize caps the reader pool to the host's CPU count, clamped to a sane
// [4, 8] range: enough for the orchestrator's concurrent heartbeat/ACK/dashboard
// reads without spending a file descriptor and WAL read-mark per idle core.
func readPoolSize() int {
	n := runtime.NumCPU()
	switch {
	case n < 4:
		return 4
	case n > 8:
		return 8
	default:
		return n
	}
}

// Close stops the flush loop, checkpoints the WAL and closes the connection
// pools. For an in-memory database the reader shares the writer pool, so it is
// closed only once. Calling Close again returns the first result.
func (d *DB) Close() error {
	d.closeOnce.Do(func() { d.closeErr = d.close() })
	return d.closeErr
}

func (d *DB) close() error {
	if d.flushStop != nil {
		close(d.flushStop)
		<-d.flushDone
	}
	var rerr error
	if d.read != nil && d.read != d.sql {
		rerr = d.read.Close()
	}
	// With the readers closed, TRUNCATE copies the whole WAL and empties it.
	_, cerr := d.sql.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	werr := d.sql.Close()
	switch {
	case werr != nil:
		return werr
	case rerr != nil:
		return rerr
	case cerr != nil:
		return fmt.Errorf("checkpointing WAL on close: %w", cerr)
	}
	return nil
}

// Ping verifies the database is reachable and responsive by running a trivial
// query (not just a pool check), so a wedged or corrupted database surfaces in
// the health endpoint instead of being reported healthy.
func (d *DB) Ping(ctx context.Context) error {
	var n int
	return d.sql.QueryRowContext(ctx, "SELECT 1").Scan(&n)
}

// SnapshotTo opens the database at srcPath and writes a consistent, standalone
// snapshot to destPath via SQLite's VACUUM INTO. It runs no migrations and needs
// no encryption key — it copies the (already-encrypted) bytes verbatim — and is
// safe to run against a live WAL database from a separate process: the result is
// a fully checkpointed single file with no -wal/-shm sidecars. destPath must not
// already exist (VACUUM INTO refuses to overwrite).
func SnapshotTo(srcPath, destPath string) error {
	conn, err := sql.Open("sqlite", srcPath)
	if err != nil {
		return fmt.Errorf("opening source database: %w", err)
	}
	defer conn.Close()

	if _, err := conn.Exec("VACUUM INTO ?", destPath); err != nil {
		return fmt.Errorf("snapshotting database: %w", err)
	}
	return nil
}
