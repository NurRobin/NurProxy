package db

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
)

// migratedMemory holds the bytes of an empty, fully migrated in-memory
// database. Only tests open ":memory:", hundreds of times per package, and
// running every migration each time took most of their run time.
var migratedMemory = sync.OnceValues(func() ([]byte, error) {
	conn, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := (&DB{sql: conn, read: conn}).migrate(); err != nil {
		return nil, err
	}
	var image []byte
	err = withDriverConn(conn, func(c any) error {
		s, ok := c.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return fmt.Errorf("driver connection %T cannot serialize", c)
		}
		image, err = s.Serialize()
		return err
	})
	return image, err
})

// loadMigratedMemory fills the empty in-memory database behind pool with the
// migrated image. The pool must be limited to one connection.
func loadMigratedMemory(pool *sql.DB) error {
	image, err := migratedMemory()
	if err != nil {
		return err
	}
	return withDriverConn(pool, func(c any) error {
		d, ok := c.(interface{ Deserialize([]byte) error })
		if !ok {
			return nil // a wrapped driver (OpenCounted): migrate runs instead
		}
		return d.Deserialize(image)
	})
}

func withDriverConn(pool *sql.DB, f func(any) error) error {
	conn, err := pool.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(f)
}
