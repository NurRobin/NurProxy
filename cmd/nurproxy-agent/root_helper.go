package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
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
	if err := runHelperRefreshBuild(helper.RefreshAllRootConfigBuildIDs, version, log.Printf); err != nil {
		log.Fatalf("Root helper build refresh failed: %v", err)
	}
}

// runHelperRefreshBuild refreshes the default and every named instance's
// root configuration and logs each outcome. It returns an error when any
// instance failed, so the package postinstall sees a non-zero exit even
// though the other instances were refreshed.
func runHelperRefreshBuild(refresh func(string) ([]helper.RootConfigRefresh, error), buildID string, logf func(string, ...any)) error {
	results, err := refresh(buildID)
	logRootHelperRefresh(results, logf)
	return err
}

func logRootHelperRefresh(results []helper.RootConfigRefresh, logf func(string, ...any)) {
	for _, result := range results {
		switch {
		case result.Err != nil:
			logf("Root helper build refresh failed for %v", result.Err)
		case result.Skipped != "":
			logf("Root helper build refresh skipped instances entry %q: %s", result.Instance, result.Skipped)
		case result.Changed:
			logf("Root helper build identity refreshed for instance %s", result.Instance)
		}
	}
}

// selfUpdateRefreshBuildID re-pins every root helper on the host after a
// self-update, since all instances run the one binary. Only the default
// instance's failure is returned: it rolls the update back, while a stale or
// broken named instance is logged and left for helper-refresh-build.
func selfUpdateRefreshBuildID(refresh func(string) ([]helper.RootConfigRefresh, error), buildID string, logf func(string, ...any)) error {
	results, _ := refresh(buildID)
	logRootHelperRefresh(results, logf)
	for _, result := range results {
		if result.Instance == instance.Default && result.Err != nil {
			return result.Err
		}
	}
	return nil
}
