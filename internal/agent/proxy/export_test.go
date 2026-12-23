package proxy

import "testing"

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
