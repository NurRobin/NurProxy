//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package proxy

import "fmt"

func acquireDirLock(lockDir, _ string) (*dirLock, error) {
	return nil, fmt.Errorf("%w: no flock on this platform", errDirLockUnavailable)
}
