package apache

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

// managedPrefix namespaces the files this backend owns under the config dir. A
// NurProxy-managed vhost lives at <dir>/nurproxy-<domain>.conf; the prefix lets
// ReadManaged and drift checks tell our files apart from the operator's
// hand-rolled ones (§4, §11).
const managedPrefix = "nurproxy-"

// confSuffix is the file extension for a managed vhost file. Both Debian
// (sites-available) and RHEL (conf.d) use a .conf extension; on RHEL conf.d only
// *.conf files are auto-included, so the suffix is load-bearing there.
const confSuffix = ".conf"

// Layout resolves the Apache directory layout the backend writes to (§9). Apache
// has two on-disk conventions:
//
//   - Debian/Ubuntu: real files in /etc/apache2/sites-available, activated by a
//     symlink in /etc/apache2/sites-enabled (what a2ensite creates). Enabled is
//     non-empty for this layout.
//   - RHEL/Fedora: a flat /etc/httpd/conf.d where every *.conf is auto-included;
//     there is no enable/disable symlink step. Enabled is empty for this layout.
//
// The agent's apache backend keys its symlink behavior off whether Enabled is
// set: with a sites-enabled dir it symlinks (Debian), without one the file's
// presence in conf.d is the activation (RHEL).
type Layout struct {
	// Available is the directory holding the real managed vhost files
	// (sites-available on Debian, conf.d on RHEL).
	Available string
	// Enabled is the directory holding activation symlinks (sites-enabled on
	// Debian). Empty for the RHEL conf.d layout, where presence == enabled.
	Enabled string
}

// IsConfD reports whether this is the flat RHEL conf.d layout (no separate
// enable step). True when there is no sites-enabled directory.
func (l Layout) IsConfD() bool { return l.Enabled == "" }

// ResolveLayout derives the Apache directory layout from a detected config dir.
// It is pure (string manipulation only) so the path logic is unit-testable
// without a host. Cases:
//
//   - configDir ends in "sites-available" → Debian; Enabled is sibling
//     sites-enabled.
//   - configDir ends in "sites-enabled" → Debian; Available is sibling
//     sites-available.
//   - configDir ends in "conf.d" → RHEL flat layout; Enabled empty.
//   - configDir is the apache2 root (contains a sites-available subdir path is
//     not known here) → default to the Debian sites-available/enabled pair.
//   - configDir is the httpd root → default to its conf.d.
//   - empty → the Debian /etc/apache2 root, or /etc/httpd when only that
//     exists on the host. filepath.Clean("") is "." and would otherwise yield
//     RELATIVE paths the agent tries to create under its (read-only) working
//     directory, failing every apply.
func ResolveLayout(configDir string) Layout {
	if strings.TrimSpace(configDir) == "" {
		configDir = "/etc/apache2"
		if _, err := os.Stat(configDir); os.IsNotExist(err) {
			if _, err := os.Stat("/etc/httpd"); err == nil {
				configDir = "/etc/httpd"
			}
		}
	}
	clean := filepath.Clean(configDir)
	base := filepath.Base(clean)
	parent := filepath.Dir(clean)

	switch base {
	case "sites-available":
		return Layout{Available: clean, Enabled: filepath.Join(parent, "sites-enabled")}
	case "sites-enabled":
		return Layout{Available: filepath.Join(parent, "sites-available"), Enabled: clean}
	case "conf.d":
		return Layout{Available: clean, Enabled: ""}
	case "httpd":
		// RHEL root: managed files live in conf.d, no enable step.
		return Layout{Available: filepath.Join(clean, "conf.d"), Enabled: ""}
	default:
		// apache2 root (or anything else): default to the Debian pair.
		return Layout{
			Available: filepath.Join(clean, "sites-available"),
			Enabled:   filepath.Join(clean, "sites-enabled"),
		}
	}
}

// ManagedFileName returns the file name a managed vhost for host occupies:
// nurproxy-<host>.conf. The host is sanitized to a safe file-name base so a
// crafted host can never escape the config dir or collide with a path separator.
// A wildcard host's file sorts after every other managed file, because httpd
// would otherwise serve the wildcard for a host with its own vhost (see
// helperprotocol.ManagedApacheVhostKey). It is pure and unit-testable.
func ManagedFileName(host string) string {
	return managedPrefix + helperprotocol.ManagedApacheVhostKey(host) + confSuffix
}

// LegacyManagedFileName returns the file name agents before the wildcard sort
// key gave host's managed vhost, or "" when that is still its name. Such a file
// loads before the host's current one and would win over it.
func LegacyManagedFileName(host string) string {
	name := managedPrefix + helperprotocol.ManagedVhostKey(host) + confSuffix
	if name == ManagedFileName(host) {
		return ""
	}
	return name
}

// AvailablePath is the absolute path of the managed vhost file for host in the
// Available directory.
func (l Layout) AvailablePath(host string) string {
	return filepath.Join(l.Available, ManagedFileName(host))
}

// EnabledPath is the absolute path of the activation symlink for host in the
// Enabled directory. Meaningless (empty Enabled) on the RHEL conf.d layout.
func (l Layout) EnabledPath(host string) string {
	if l.Enabled == "" {
		return ""
	}
	return filepath.Join(l.Enabled, ManagedFileName(host))
}

// IsManagedFile reports whether a file name (not a full path) is one this
// backend owns — used by ReadManaged and drift checks to skip the operator's
// own vhosts. It is pure and unit-testable.
func IsManagedFile(name string) bool {
	return strings.HasPrefix(name, managedPrefix) && strings.HasSuffix(name, confSuffix)
}
