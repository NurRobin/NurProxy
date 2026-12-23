// Package instance names one of several NurProxy agents on the same host and
// derives every host path that belongs to it. The unnamed (default) instance
// maps to the paths agents have always used, so existing installations need
// no migration.
package instance

import (
	"fmt"
	"path/filepath"
	"regexp"
)

// Default is the name of the instance every agent was before instances
// existed. "" means the same.
const Default = "default"

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// reserved are names that pass nameRe but must never name an instance:
//   - "helper" would map an instance path onto the default instance's: the
//     named helper socket NAME.sock shares its directory with the default
//     helper.sock.
//   - "locks" would make the instance's user and group nurproxy-locks, the
//     group every agent unit gets as a supplementary group for the config dir
//     lock dir (install.AgentLockGroup). Every agent could then write that
//     instance's helper-staging and include dirs and open its helper socket.
var reserved = map[string]bool{"helper": true, "locks": true}

// Validate accepts "" and Default, and otherwise 1 to 32 lowercase letters,
// digits and inner dashes, so a name is safe in paths, unit names and
// systemd template arguments. Reserved names are refused.
func Validate(name string) error {
	if IsDefault(name) {
		return nil
	}
	if reserved[name] {
		return fmt.Errorf("instance name %q is reserved (its paths or its group would collide with those of the default instance or of every agent)", name)
	}
	if nameRe.MatchString(name) {
		return nil
	}
	return fmt.Errorf("invalid instance name %q (use 1-32 lowercase letters, digits and dashes, not at the start or end)", name)
}

// IsDefault reports whether name is the unnamed instance.
func IsDefault(name string) bool {
	return name == "" || name == Default
}

// Paths are the host locations of one instance.
type Paths struct {
	// AgentUnit is the systemd unit of the agent.
	AgentUnit string
	// HelperSocketUnit and HelperServiceUnit are the root helper's units.
	HelperSocketUnit  string
	HelperServiceUnit string
	// EnvFile is the environment file the agent unit reads.
	EnvFile string
	// Root is the instance's directory under /var/lib.
	Root string
	// DataDir is the unprivileged agent's state directory.
	DataDir string
	// HelperStoreDir, HelperStagingDir and CertDir belong to the root helper.
	HelperStoreDir   string
	HelperStagingDir string
	CertDir          string
	// HelperSocket is the root helper's socket.
	HelperSocket string
	// HelperConfig is the root helper's configuration file.
	HelperConfig string
	// NginxIncludeDir is where the instance's nginx vhosts go when it shares
	// an nginx with other instances; nginx.conf includes it. Empty for the
	// default instance, which uses the host's own layout.
	NginxIncludeDir string
	// ApacheIncludeDir and ApacheIncludeDirRHEL are the instance's Apache
	// vhost directory on a Debian (/etc/apache2) and a RHEL (/etc/httpd)
	// layout; the main config includes it with IncludeOptional. Each follows
	// its distribution's convention: Debian keeps vhosts in flat directories
	// next to apache2.conf (sites-enabled, conf-enabled), RHEL in a conf.d
	// directory. Use ApacheInclude to pick one for a server root. Empty for
	// the default instance.
	ApacheIncludeDir     string
	ApacheIncludeDirRHEL string
}

// ApacheInclude returns the instance's Apache include dir for the server
// root serverRoot: the RHEL layout for /etc/httpd, otherwise Debian's.
func (p Paths) ApacheInclude(serverRoot string) string {
	if filepath.Clean(serverRoot) == "/etc/httpd" {
		return p.ApacheIncludeDirRHEL
	}
	return p.ApacheIncludeDir
}

// For returns the paths of the instance name. Callers validate name first;
// For panics on an invalid one, because a bad name must never reach a path.
func For(name string) Paths {
	if err := Validate(name); err != nil {
		panic(err)
	}
	if IsDefault(name) {
		return Paths{
			AgentUnit:         "nurproxy-agent.service",
			HelperSocketUnit:  "nurproxy-agent-helper.socket",
			HelperServiceUnit: "nurproxy-agent-helper.service",
			EnvFile:           "/etc/nurproxy-agent/agent.env",
			Root:              "/var/lib/nurproxy-agent",
			DataDir:           "/var/lib/nurproxy-agent/state",
			HelperStoreDir:    "/var/lib/nurproxy-agent/helper",
			HelperStagingDir:  "/var/lib/nurproxy-agent/helper-staging",
			CertDir:           "/var/lib/nurproxy-agent/certs",
			HelperSocket:      "/run/nurproxy-agent-helper/helper.sock",
			HelperConfig:      "/etc/nurproxy-agent/root-helper.json",
		}
	}
	root := filepath.Join("/var/lib/nurproxy-agent", "instances", name)
	return Paths{
		AgentUnit:         "nurproxy-agent@" + name + ".service",
		HelperSocketUnit:  "nurproxy-agent-helper@" + name + ".socket",
		HelperServiceUnit: "nurproxy-agent-helper@" + name + ".service",
		EnvFile:           filepath.Join("/etc/nurproxy-agent/instances", name, "agent.env"),
		Root:              root,
		DataDir:           filepath.Join(root, "state"),
		HelperStoreDir:    filepath.Join(root, "helper"),
		HelperStagingDir:  filepath.Join(root, "helper-staging"),
		CertDir:           filepath.Join(root, "certs"),
		HelperSocket:      filepath.Join("/run/nurproxy-agent-helper", name+".sock"),
		HelperConfig:      filepath.Join("/etc/nurproxy-agent/instances", name, "root-helper.json"),
		NginxIncludeDir:   filepath.Join("/etc/nginx", "nurproxy-"+name, "conf.d"),

		ApacheIncludeDir:     filepath.Join("/etc/apache2", "nurproxy-"+name),
		ApacheIncludeDirRHEL: filepath.Join("/etc/httpd", "nurproxy-"+name, "conf.d"),
	}
}
