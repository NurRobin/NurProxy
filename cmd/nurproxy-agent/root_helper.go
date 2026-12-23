package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/NurRobin/NurProxy/internal/agent/helper"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
)

// validateRootHelperInvocation accepts no arguments (the default instance) or
// exactly "--instance NAME" with a valid instance name, and returns the
// instance to serve. Everything else, such as a caller-selected config path,
// is refused.
func validateRootHelperInvocation(args []string, effectiveUID int) (string, error) {
	name := instance.Default
	switch {
	case len(args) == 0:
	case len(args) == 2 && args[0] == "--instance":
		if args[1] == "" {
			return "", fmt.Errorf("root-helper --instance requires a name")
		}
		if err := instance.Validate(args[1]); err != nil {
			return "", err
		}
		name = args[1]
	default:
		return "", fmt.Errorf("root-helper accepts no arguments or exactly --instance NAME")
	}
	if effectiveUID != 0 {
		return "", fmt.Errorf("root-helper requires effective uid 0")
	}
	return name, nil
}

func cmdRootHelper(args []string) {
	name, err := validateRootHelperInvocation(args, os.Geteuid())
	if err != nil {
		log.Fatalf("Root helper invocation refused: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := helper.RunRootHelper(ctx, version, name); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("Root helper failed closed: %v", err)
	}
}

func validateHelperRefreshInvocation(args []string, effectiveUID int, buildID string) error {
	if len(args) != 0 {
		return fmt.Errorf("helper-refresh-build accepts no arguments")
	}
	if effectiveUID != 0 {
		return fmt.Errorf("helper-refresh-build requires effective uid 0")
	}
	if buildID == "" {
		return fmt.Errorf("helper-refresh-build requires an immutable build identity")
	}
	return nil
}

func cmdHelperRefreshBuild(args []string) {
	if err := validateHelperRefreshInvocation(args, os.Geteuid(), version); err != nil {
		log.Fatalf("Root helper build refresh refused: %v", err)
	}
	refreshed, err := refreshRootHelperBuildIDs(version, configuredHelperInstances, helper.RefreshRootConfigBuildIDFor)
	for _, name := range refreshed {
		log.Printf("Root helper build identity refreshed (instance %s)", name)
	}
	if err != nil {
		log.Fatalf("Root helper build refresh failed: %v", err)
	}
}

// helperInstancesDir holds one directory per named instance, each with that
// instance's root-helper.json.
var helperInstancesDir = filepath.Dir(filepath.Dir(instance.For("x").HelperConfig))

// configuredHelperInstances lists the named instances that have a
// configuration directory: real directories under /etc/nurproxy-agent/instances
// with a valid instance name. Anything else there is ignored.
func configuredHelperInstances() ([]string, error) {
	entries, err := os.ReadDir(helperInstancesDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || instance.IsDefault(name) || instance.Validate(name) != nil {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// refreshRootHelperBuildIDs re-pins every root helper on this host to buildID:
// the default instance's and each named instance's. The instances share the
// one agent binary, so after an upgrade a helper left on the old build would
// refuse its agent. It tries every instance and returns the ones it changed
// along with all errors.
func refreshRootHelperBuildIDs(buildID string, list func() ([]string, error), refresh func(name, buildID string) (bool, error)) ([]string, error) {
	names, listErr := list()
	var refreshed []string
	var errs []error
	if listErr != nil {
		errs = append(errs, fmt.Errorf("list helper instances: %w", listErr))
	}
	for _, name := range append([]string{instance.Default}, names...) {
		changed, err := refresh(name, buildID)
		if err != nil {
			errs = append(errs, fmt.Errorf("instance %s: %w", name, err))
			continue
		}
		if changed {
			refreshed = append(refreshed, name)
		}
	}
	return refreshed, errors.Join(errs...)
}
