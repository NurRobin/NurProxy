package install

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
)

// ensureSystemUser creates the system user name, with a group of the same
// name and no login, when it is missing. home is only recorded, not created.
func ensureSystemUser(name, home string, out io.Writer) error {
	if name == "" || name == "root" {
		return nil
	}
	_, err := user.Lookup(name)
	if err == nil {
		return nil
	}
	var unknownUser user.UnknownUserError
	if !errors.As(err, &unknownUser) {
		return fmt.Errorf("looking up service user %q: %w", name, err)
	}
	_, err = user.LookupGroup(name)
	var unknownGroup user.UnknownGroupError
	groupExists := err == nil
	if err != nil && !errors.As(err, &unknownGroup) {
		return fmt.Errorf("looking up group %q: %w", name, err)
	}
	commands, err := systemUserCommands(runtime.GOOS, func(tool string) bool {
		_, err := exec.LookPath(tool)
		return err == nil
	}, name, home, groupExists)
	if err != nil {
		return err
	}
	for _, args := range commands {
		if output, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("creating service user %q: %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
		}
	}
	fprintf(out, "• created system user %s\n", name)
	return nil
}

// systemUserCommands returns the commands that create the user with the tools
// of this host: shadow's useradd (most Linux), BusyBox's adduser (Alpine) or
// pw (FreeBSD).
func systemUserCommands(goos string, has func(tool string) bool, name, home string, groupExists bool) ([][]string, error) {
	var group, account []string
	switch {
	case goos == "freebsd" && has("pw"):
		group = []string{"pw", "groupadd", name}
		account = []string{"pw", "useradd", name, "-g", name, "-d", home, "-s", "/usr/sbin/nologin", "-c", "NurProxy service"}
	case goos == "linux" && has("useradd") && has("groupadd"):
		group = []string{"groupadd", "--system", name}
		account = []string{"useradd", "--system", "--gid", name, "--home-dir", home, "--no-create-home", "--shell", "/usr/sbin/nologin", name}
	case goos == "linux" && has("adduser") && has("addgroup"):
		group = []string{"addgroup", "-S", name}
		account = []string{"adduser", "-S", "-D", "-H", "-h", home, "-s", "/sbin/nologin", "-G", name, name}
	default:
		return nil, fmt.Errorf("the service user %q does not exist and there is no known way to create it on this host; "+
			"create it as a system user first, or pass --user with an existing user", name)
	}
	if groupExists {
		return [][]string{account}, nil
	}
	return [][]string{group, account}, nil
}
