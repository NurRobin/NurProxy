package proxy

import (
	"errors"
	"testing"
)

// SetEtcRootForTest moves the default and per-instance proxy layouts that
// decide a config dir's owner under root for the duration of t.
func SetEtcRootForTest(t testing.TB, root string) {
	t.Helper()
	old := etcRoot
	etcRoot = root
	t.Cleanup(func() { etcRoot = old })
}

// HoldDirLockForTest takes the lock for dir in lockDir as some other process
// would, and releases it when t ends.
func HoldDirLockForTest(t testing.TB, lockDir, dir string) {
	t.Helper()
	l, err := acquireDirLock(lockDir, dir)
	if err != nil {
		t.Fatalf("hold lock for %s: %v", dir, err)
	}
	t.Cleanup(l.release)
}

// SetLockUsersForTest makes this agent run as uid self and resolves the
// instance users in users (name -> uid) for the lock file owner check; any
// other name does not exist.
func SetLockUsersForTest(t testing.TB, self int, users map[string]int) {
	t.Helper()
	oldSelf, oldLookup := currentUID, lookupUID
	currentUID = func() int { return self }
	lookupUID = func(name string) (int, error) {
		if uid, ok := users[name]; ok {
			return uid, nil
		}
		return -1, errors.New("unknown user " + name)
	}
	t.Cleanup(func() { currentUID, lookupUID = oldSelf, oldLookup })
}
