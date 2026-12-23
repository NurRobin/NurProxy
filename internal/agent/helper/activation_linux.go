//go:build linux

package helper

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
)

const activationSocketName = "nurproxy-agent-helper"

// activationSocketNameFor is the FileDescriptorName the helper socket unit of
// the instance name passes: the default unit keeps the historic name, a named
// instance's unit appends the instance so a helper never adopts another
// instance's socket.
func activationSocketNameFor(name string) string {
	if instance.IsDefault(name) {
		return activationSocketName
	}
	return activationSocketName + "-" + name
}

func activationFD(getenv func(string) string, pid int, name string) (int, error) {
	if err := instance.Validate(name); err != nil {
		return -1, fmt.Errorf("socket activation instance is invalid: %w", err)
	}
	listenPID, err := strconv.Atoi(getenv("LISTEN_PID"))
	if err != nil || listenPID != pid {
		return -1, fmt.Errorf("socket activation LISTEN_PID does not match helper process")
	}
	listenFDs, err := strconv.Atoi(getenv("LISTEN_FDS"))
	if err != nil || listenFDs != 1 {
		return -1, fmt.Errorf("socket activation requires exactly one descriptor")
	}
	if getenv("LISTEN_FDNAMES") != activationSocketNameFor(name) {
		return -1, fmt.Errorf("socket activation descriptor name is invalid")
	}
	return 3, nil
}

// SystemdListener adopts the default instance's activated helper socket.
func SystemdListener() (*net.UnixListener, error) {
	return SystemdListenerFor(instance.Default)
}

// SystemdListenerFor adopts the activated helper socket of the instance name.
func SystemdListenerFor(name string) (*net.UnixListener, error) {
	fd, err := activationFD(os.Getenv, os.Getpid(), name)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), activationSocketNameFor(name))
	if file == nil {
		return nil, fmt.Errorf("socket activation descriptor is invalid")
	}
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		return nil, fmt.Errorf("adopt socket activation descriptor: %w", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		return nil, fmt.Errorf("socket activation descriptor is not a unix listener")
	}
	if unixListener.Addr().Network() != "unixpacket" {
		_ = listener.Close()
		return nil, fmt.Errorf("socket activation descriptor is not SOCK_SEQPACKET")
	}
	return unixListener, nil
}
