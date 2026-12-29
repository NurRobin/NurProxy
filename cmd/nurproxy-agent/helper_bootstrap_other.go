//go:build !linux

package main

import (
	"fmt"
	"log"
	"os"
	"syscall"
)

func cmdHelperBootstrap(_ []string) {
	log.Fatal("Root helper bootstrap is supported only on Linux")
}

// dropHelperBootstrapPrivileges switches this process for good to uid and gid.
func dropHelperBootstrapPrivileges(uid, gid uint32) error {
	if uid == 0 || gid == 0 {
		return fmt.Errorf("the target user and group must not be root")
	}
	if err := syscall.Setgroups([]int{int(gid)}); err != nil {
		return fmt.Errorf("replace supplementary groups: %w", err)
	}
	if err := syscall.Setgid(int(gid)); err != nil {
		return fmt.Errorf("drop group identity: %w", err)
	}
	if err := syscall.Setuid(int(uid)); err != nil {
		return fmt.Errorf("drop user identity: %w", err)
	}
	if os.Getuid() != int(uid) || os.Geteuid() != int(uid) || os.Getgid() != int(gid) || os.Getegid() != int(gid) {
		return fmt.Errorf("the switch to user %d did not take effect", uid)
	}
	return nil
}
