//go:build !linux

package tunnel

import "os/exec"

// setParentDeathSignal has no counterpart outside Linux; the agent stops the
// connector on a normal shutdown.
func setParentDeathSignal(*exec.Cmd) {}
