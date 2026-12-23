//go:build linux

package helper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/user"
	"strconv"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

const DefaultRootConfigPath = "/etc/nurproxy-agent/root-helper.json"

// RunRootHelper starts only the local socket-activated privileged service of
// the instance name ("" or instance.Default for the default instance). It
// does not initialize the agent HTTP API, outbound clients, adoption, or DDNS.
func RunRootHelper(ctx context.Context, buildID, name string) error {
	if err := instance.Validate(name); err != nil {
		return fmt.Errorf("invalid helper instance: %w", err)
	}
	if !validConfigID(buildID) {
		return fmt.Errorf("invalid helper build identity")
	}
	if err := validateSelfExecutable(0); err != nil {
		return fmt.Errorf("helper executable is not trusted: %w", err)
	}
	// LoadRootConfigFor validates the configuration against the instance's
	// compiled paths before the key or journal below touch any of them.
	config, err := LoadRootConfigFor(name)
	if err != nil {
		return err
	}
	key, err := LoadOrCreateAttestationKey(config.AttestationPrivateKeyFile)
	if err != nil {
		return fmt.Errorf("load helper attestation key: %w", err)
	}
	journal, err := NewJournal(config.StoreDir, 0)
	if err != nil {
		return fmt.Errorf("open helper journal: %w", err)
	}
	if err := journal.Recover(); err != nil {
		return fmt.Errorf("recover helper journal: %w", err)
	}
	proxyHost := systemProxyServiceHost{agentUID: config.AgentUID}
	actions, err := compiledRootActions(name, config, journal, proxyHost)
	if err != nil {
		return fmt.Errorf("compile helper actions: %w", err)
	}
	engine, err := NewEngine(config, buildID, journal, key, actions)
	if err != nil {
		return fmt.Errorf("initialize helper engine: %w", err)
	}
	if config.ManagedApply != nil {
		managedApply, err := newManagedApplyAction(name, config.AgentUID, config.ProxyTarget, *config.ManagedApply, journal, proxyHost)
		if err != nil {
			return fmt.Errorf("compile managed apply action: %w", err)
		}
		if err := engine.SetManagedApplyHandler(managedApply); err != nil {
			return fmt.Errorf("enable managed apply action: %w", err)
		}
	}
	listener, err := SystemdListenerFor(name)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := NewServer(engine)
	server.SetIdleExit(config.IdleExit())
	// The first pass after an upgrade can face tens of thousands of records, so
	// it runs beside the server; it takes the journal lock only per batch. It
	// holds the server so an idle exit cannot cut it short.
	release := server.Hold()
	go func() {
		defer release()
		result, err := journal.Prune(time.Now().UTC())
		if err != nil {
			slog.Warn("helper journal retention failed at startup", "error", err)
		}
		if result.Operations > 0 {
			slog.Info("helper journal retention pruned finished operations", "operations", result.Operations, "grants", result.Grants, "snapshots", result.Snapshots)
		}
	}()
	err = server.Serve(ctx, listener)
	if errors.Is(err, ErrIdleExit) {
		slog.Debug("helper idle, exiting until the next request", "idle", config.IdleExit())
		return nil
	}
	return err
}

// namedInstanceProxyActions are the proxy service actions a named instance's
// helper offers: reloading the proxy it shares with the other instances after
// an apply. Installing packages, the firewall and starting or restarting the
// proxy act on the whole host and stay with the default instance's helper.
// Besides these, a named helper repairs its own agent unit's sandbox and its
// own staging directory (instanceRootActions).
var namedInstanceProxyActions = []helperprotocol.Action{helperprotocol.ActionValidateReloadProxy}

func compiledRootActions(name string, config RootConfig, journal *Journal, proxyHost proxyServiceHost) (map[helperprotocol.Action]ActionHandler, error) {
	if err := instance.Validate(name); err != nil {
		return nil, fmt.Errorf("invalid helper instance: %w", err)
	}
	actions := make(map[helperprotocol.Action]ActionHandler, 7)
	proxyActions := []helperprotocol.Action{
		helperprotocol.ActionValidateReloadProxy,
		helperprotocol.ActionStartProxy,
		helperprotocol.ActionRestartProxy,
	}
	if !instance.IsDefault(name) {
		proxyActions = namedInstanceProxyActions
	}
	for _, action := range proxyActions {
		handler, err := newProxyServiceAction(action, config.ProxyTarget, journal, proxyHost)
		if err != nil {
			return nil, err
		}
		actions[action] = handler
	}
	if err := addInstanceRootActions(actions, name, config, journal); err != nil {
		return nil, err
	}
	if !instance.IsDefault(name) {
		return actions, nil
	}
	packageHandler, err := newPackageInstallAction(config.ProxyTarget, config.PackageTarget, journal, systemPackageHost{})
	if err != nil {
		return nil, err
	}
	actions[helperprotocol.ActionInstallSupportedPackage] = packageHandler
	if config.FirewallTarget != nil {
		firewallHandler, err := newFirewallAction(config.ProxyTarget.Kind, *config.FirewallTarget, journal, systemFirewallHost{})
		if err != nil {
			return nil, err
		}
		actions[helperprotocol.ActionOpenProxyFirewallPorts] = firewallHandler
	}
	return actions, nil
}

// addInstanceRootActions registers the actions that touch only the instance
// name's own agent unit and staging directory. Their targets come from
// instance.For, never from the configuration or a request.
func addInstanceRootActions(actions map[helperprotocol.Action]ActionHandler, name string, config RootConfig, journal *Journal) error {
	target, err := agentSandboxTargetFor(name)
	if err != nil {
		return err
	}
	sandboxHandler, err := newAgentSandboxAction(config.ProxyTarget.Kind, target, journal, systemAgentSandboxHost{systemctl: config.ProxyTarget.SystemctlBinary, target: target})
	if err != nil {
		return err
	}
	actions[helperprotocol.ActionRepairAgentSandboxPaths] = sandboxHandler
	stagingDir, err := managedAccessPathFor(name)
	if err != nil {
		return err
	}
	account, err := user.Lookup(config.AgentUser)
	if err != nil {
		return err
	}
	agentGID, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil || agentGID == 0 {
		return fmt.Errorf("configured agent group identity is invalid")
	}
	accessHandler, err := newManagedAccessAction(config.ProxyTarget.Kind, stagingDir, uint32(agentGID), journal, systemManagedAccessHost{path: stagingDir})
	if err != nil {
		return err
	}
	actions[helperprotocol.ActionRepairManagedPathAccess] = accessHandler
	return nil
}
