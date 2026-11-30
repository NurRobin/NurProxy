package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"sync/atomic"
)

// QueryCounter counts the statements a DB opened with OpenCounted sends to
// SQLite. Tests and benchmarks use it to pin how many round trips and commits
// a code path costs, independent of how many rows it touches.
type QueryCounter struct {
	queries atomic.Int64
	execs   atomic.Int64
	commits atomic.Int64
}

// Queries is the number of statements that returned rows.
func (c *QueryCounter) Queries() int64 { return c.queries.Load() }

// Execs is the number of statements that returned no rows, inside a
// transaction or not.
func (c *QueryCounter) Execs() int64 { return c.execs.Load() }

// Commits is the number of write units: committed transactions plus
// statements executed outside a transaction (each commits on its own).
func (c *QueryCounter) Commits() int64 { return c.commits.Load() }

// Reset sets every count back to zero.
func (c *QueryCounter) Reset() {
	c.queries.Store(0)
	c.execs.Store(0)
	c.commits.Store(0)
}

// OpenCounted is Open with every connection wrapped in a QueryCounter.
func OpenCounted(dbPath string, cryptoKey []byte) (*DB, *QueryCounter, error) {
	probe, err := sql.Open("sqlite", "")
	if err != nil {
		return nil, nil, fmt.Errorf("resolving sqlite driver: %w", err)
	}
	drv := probe.Driver()
	_ = probe.Close()

	counter := &QueryCounter{}
	d, err := open(dbPath, cryptoKey, func(dsn string) (*sql.DB, error) {
		return sql.OpenDB(countingConnector{dsn: dsn, drv: drv, c: counter}), nil
	})
	if err != nil {
		return nil, nil, err
	}
	return d, counter, nil
}

type countingConnector struct {
	dsn string
	drv driver.Driver
	c   *QueryCounter
}

func (k countingConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := k.drv.Open(k.dsn)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, c: k.c}, nil
}

func (k countingConnector) Driver() driver.Driver { return k.drv }

// countingConn forwards to the sqlite connection. database/sql never uses one
// connection from two goroutines at once, so inTx needs no lock.
type countingConn struct {
	driver.Conn
	c    *QueryCounter
	inTx bool
}

func (w *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	w.c.execs.Add(1)
	if !w.inTx {
		w.c.commits.Add(1)
	}
	return w.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (w *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	w.c.queries.Add(1)
	return w.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (w *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	return w.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, query)
}

func (w *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := w.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	w.inTx = true
	return &countingTx{Tx: tx, w: w}, nil
}

func (w *countingConn) Ping(ctx context.Context) error {
	return w.Conn.(driver.Pinger).Ping(ctx)
}

func (w *countingConn) ResetSession(ctx context.Context) error {
	return w.Conn.(driver.SessionResetter).ResetSession(ctx)
}

func (w *countingConn) IsValid() bool {
	return w.Conn.(driver.Validator).IsValid()
}

type countingTx struct {
	driver.Tx
	w *countingConn
}

func (t *countingTx) Commit() error {
	t.w.inTx = false
	err := t.Tx.Commit()
	if err == nil {
		t.w.c.commits.Add(1)
	}
	return err
}

func (t *countingTx) Rollback() error {
	t.w.inTx = false
	return t.Tx.Rollback()
}
