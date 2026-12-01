package api

import (
	"path"
	"regexp"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// trustedBinaryDirs are the only directories a reported proxy binary may live
// in. The dashboard turns the binary into a NOPASSWD sudoers entry, so a path
// the agent itself can write (its data dir, /tmp, /opt/...) must never reach it.
var trustedBinaryDirs = map[string]bool{
	"/usr/sbin": true, "/usr/bin": true, "/sbin": true, "/bin": true,
	"/usr/local/sbin": true, "/usr/local/bin": true,
}

// detectionPathChars is what a reported path may consist of: no whitespace,
// no shell or sudoers syntax, no glob characters.
var detectionPathChars = regexp.MustCompile(`^/[A-Za-z0-9._/+-]+$`)

// cleanAbsPath reports whether p is an absolute path in canonical form (no
// "..", no "//", no trailing slash) made only of detectionPathChars.
func cleanAbsPath(p string) bool {
	return detectionPathChars.MatchString(p) && path.Clean(p) == p
}

// trustedBinaryPath reports whether a reported proxy binary sits directly in
// one of the trustedBinaryDirs.
func trustedBinaryPath(p string) bool {
	return cleanAbsPath(p) && trustedBinaryDirs[path.Dir(p)]
}

// configRoots are the proxy config roots per kind that the dashboard may hand
// out group write in (mirrors PERM_CONFIG_ROOTS in web/src/lib/install.ts).
var configRoots = map[string][]string{
	"nginx":  {"/etc/nginx"},
	"apache": {"/etc/apache2", "/etc/httpd"},
	"caddy":  {"/etc/caddy"},
}

// trustedConfigDir reports whether a reported config dir is one of the roots
// for its kind or one level below it (sites-available, conf.d). Caddy's whole
// directory is granted, so it has to be the root itself.
func trustedConfigDir(kind, p string) bool {
	if !cleanAbsPath(p) {
		return false
	}
	for _, root := range configRoots[kind] {
		if p == root {
			return true
		}
		if kind != "caddy" && path.Dir(p) == root {
			return true
		}
	}
	return false
}

// scrubDetectionPaths drops a reported binary path or config dir that the
// dashboard must not build host permissions from, and returns which fields it
// dropped. Detection is self-reported by the agent, so a compromised agent
// could otherwise steer the sudoers block towards a file it can write.
func scrubDetectionPaths(d *models.ProxyDetection) []string {
	if d == nil {
		return nil
	}
	var dropped []string
	if d.BinaryPath != "" && !trustedBinaryPath(d.BinaryPath) {
		d.BinaryPath = ""
		dropped = append(dropped, "binary_path")
	}
	if d.ConfigDir != "" && !trustedConfigDir(d.Kind, d.ConfigDir) {
		d.ConfigDir = ""
		dropped = append(dropped, "config_dir")
	}
	return dropped
}
