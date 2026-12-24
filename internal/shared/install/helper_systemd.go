package install

import "fmt"

const rootHelperSocketPath = "/run/nurproxy-agent-helper/helper.sock"

// rootHelperUnitNames are the names that differ between the default
// instance's helper units and the template units of named instances.
type rootHelperUnitNames struct {
	descriptionSuffix string
	socketUnit        string
	serviceUnit       string
	agentUnit         string
	socketPath        string
	fdName            string
	socketUser        string
	instanceArgs      string
}

var defaultRootHelperUnitNames = rootHelperUnitNames{
	socketUnit:  "nurproxy-agent-helper.socket",
	serviceUnit: "nurproxy-agent-helper.service",
	agentUnit:   "nurproxy-agent.service",
	socketPath:  rootHelperSocketPath,
	fdName:      "nurproxy-agent-helper",
	socketUser:  "nurproxy",
}

// templateRootHelperUnitNames are the systemd template forms of a named
// instance's paths (see instance.For): %i is the instance name.
var templateRootHelperUnitNames = rootHelperUnitNames{
	descriptionSuffix: " (instance %i)",
	socketUnit:        "nurproxy-agent-helper@%i.socket",
	serviceUnit:       "nurproxy-agent-helper@%i.service",
	agentUnit:         "nurproxy-agent@%i.service",
	socketPath:        "/run/nurproxy-agent-helper/%i.sock",
	fdName:            "nurproxy-agent-helper-%i",
	socketUser:        "nurproxy-%i",
	instanceArgs:      " --instance %i",
}

// RenderRootHelperUnit renders the default instance's root helper service.
func RenderRootHelperUnit(binaryPath string) string {
	return renderRootHelperUnit(binaryPath, defaultRootHelperUnitNames)
}

// RenderRootHelperTemplateUnit renders nurproxy-agent-helper@.service, the
// root helper of a named instance.
func RenderRootHelperTemplateUnit(binaryPath string) string {
	return renderRootHelperUnit(binaryPath, templateRootHelperUnitNames)
}

// RenderRootHelperSocket renders the default instance's helper socket.
func RenderRootHelperSocket() string {
	return renderRootHelperSocket(defaultRootHelperUnitNames)
}

// RenderRootHelperTemplateSocket renders nurproxy-agent-helper@.socket, the
// helper socket of a named instance, which only that instance's agent user
// may connect to.
func RenderRootHelperTemplateSocket() string {
	return renderRootHelperSocket(templateRootHelperUnitNames)
}

// AgentLockDir is the tmpfiles.d lock dir (deploy/packaging/nurproxy-agent.tmpfiles)
// where agents lock the proxy config dir they manage. The packaged agent units
// make it writable under ProtectSystem=strict; "-" skips it when absent.
const AgentLockDir = "/run/nurproxy-agent-locks"

// AgentLockGroup owns AgentLockDir and nothing else. The packaged agent units,
// default and named, get it as a supplementary group. It is deliberately not
// the group nurproxy, which opens the default agent's root helper socket,
// agent.env and helper-staging: no instance user may ever get that group.
const AgentLockGroup = "nurproxy-locks"

// AgentTemplateService is the agent of a named instance as the template unit
// nurproxy-agent@.service: the same hardening as the default agent, with
// every path, the user and the helper socket taken from the instance name.
func AgentTemplateService(binaryPath string) Service {
	const root = "/var/lib/nurproxy-agent/instances/%i"
	return Service{
		Name:        "nurproxy-agent@",
		Description: "NurProxy agent (instance %i)",
		BinaryPath:  binaryPath,
		// The flag outranks an NP_INSTANCE line in the EnvironmentFile, which
		// would otherwise override Environment= below.
		Args:                []string{"--instance", "%i", "--data-dir", root + "/state"},
		User:                "nurproxy-%i",
		Group:               "nurproxy-%i",
		SupplementaryGroups: []string{AgentLockGroup},
		DataDir:             root + "/state",
		EnvFile:             "/etc/nurproxy-agent/instances/%i/agent.env",
		UnitEnvironment:     []string{"NP_INSTANCE=%i"},
		AfterUnits:          []string{templateRootHelperUnitNames.socketUnit},
		WantsUnits:          []string{templateRootHelperUnitNames.socketUnit},
		// helper-bootstrap creates the staging directory; an instance that
		// runs without a root helper does not have it.
		WritePaths:   []string{"-" + root + "/helper-staging", "-" + AgentLockDir},
		Capabilities: AgentCapabilities,
	}
}

func renderRootHelperUnit(binaryPath string, n rootHelperUnitNames) string {
	return fmt.Sprintf(`[Unit]
Description=NurProxy privileged recovery helper%s
Requires=%s
After=%s

[Service]
Type=exec
ExecStart=%s root-helper%s
User=root
Group=root
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
`, n.descriptionSuffix, n.socketUnit, n.socketUnit, binaryPath, n.instanceArgs)
}

func renderRootHelperSocket(n rootHelperUnitNames) string {
	return fmt.Sprintf(`[Unit]
Description=NurProxy privileged recovery helper socket%s
Before=%s

[Socket]
ListenSequentialPacket=%s
FileDescriptorName=%s
SocketUser=%s
SocketGroup=%s
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=true
Service=%s

[Install]
WantedBy=sockets.target
`, n.descriptionSuffix, n.agentUnit, n.socketPath, n.fdName, n.socketUser, n.socketUser, n.serviceUnit)
}
