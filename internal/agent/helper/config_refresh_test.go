//go:build linux

package helper

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

func writeRefreshFixture(t *testing.T, path string, cfg RootConfig) {
	t.Helper()
	payload, err := helperprotocol.CanonicalBytes(rootConfigWire(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdirTrusted(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshAllRootConfigBuildIDsCoversEveryInstance(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, _ := strconv.ParseUint(current.Uid, 10, 32)
	uid := uint32(uid64)
	forInstance := func(name string) RootConfig {
		cfg := instanceRootConfig(name, "nginx", nil)
		cfg.AgentUser, cfg.AgentUID, cfg.ExpectedBuildID = current.Username, uid, "dev-old"
		return cfg
	}

	trust := filepath.Join(t.TempDir(), "etc")
	instances := filepath.Join(trust, "instances")
	mkdirTrusted(t, trust)
	mkdirTrusted(t, instances)
	defaultPath := filepath.Join(trust, "root-helper.json")
	writeRefreshFixture(t, defaultPath, forInstance(instance.Default))
	for _, name := range []string{"alpha", "beta", "gamma", "delta", "Upper", "default", "group-writable"} {
		mkdirTrusted(t, filepath.Join(instances, name))
	}
	writeRefreshFixture(t, filepath.Join(instances, "alpha", "root-helper.json"), forInstance("alpha"))
	current2 := forInstance("beta")
	current2.ExpectedBuildID = "dev-new"
	writeRefreshFixture(t, filepath.Join(instances, "beta", "root-helper.json"), current2)
	// gamma holds alpha's configuration: binding to the directory's instance
	// must refuse it.
	writeRefreshFixture(t, filepath.Join(instances, "gamma", "root-helper.json"), forInstance("alpha"))
	// delta has no helper configuration at all.
	writeRefreshFixture(t, filepath.Join(instances, "Upper", "root-helper.json"), forInstance("alpha"))
	writeRefreshFixture(t, filepath.Join(instances, "default", "root-helper.json"), forInstance(instance.Default))
	writeRefreshFixture(t, filepath.Join(instances, "group-writable", "root-helper.json"), forInstance("group-writable"))
	if err := os.Chmod(filepath.Join(instances, "group-writable"), 0o775); err != nil {
		t.Fatal(err)
	}
	// A symlinked instance directory pointing at a trusted configuration
	// elsewhere must not be followed.
	elsewhere := filepath.Join(t.TempDir(), "zeta")
	mkdirTrusted(t, elsewhere)
	writeRefreshFixture(t, filepath.Join(elsewhere, "root-helper.json"), forInstance("zeta"))
	if err := os.Symlink(elsewhere, filepath.Join(instances, "zeta")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instances, "notes"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	results, err := refreshAllRootConfigBuildIDs(defaultRootConfigLocation(defaultPath), trust, "dev-new", uid, user.Lookup)
	if err == nil {
		t.Fatal("refresh with broken instances reported success")
	}
	if len(results) == 0 || results[0].Instance != instance.Default || !results[0].Changed || results[0].Err != nil {
		t.Fatalf("default result = %+v", results)
	}
	// results[1:] are the entries of the instances directory; a directory
	// named "default" there must never stand for the default instance.
	byName := map[string]RootConfigRefresh{}
	for _, result := range results[1:] {
		byName[result.Instance] = result
	}
	for name, want := range map[string]struct {
		changed bool
		skipped string
		failed  bool
	}{
		"default":        {skipped: "not a valid instance name"},
		"alpha":          {changed: true},
		"beta":           {},
		"delta":          {},
		"gamma":          {failed: true},
		"group-writable": {failed: true},
		"Upper":          {skipped: "not a valid instance name"},
		"zeta":           {skipped: "symlink"},
		"notes":          {skipped: "not a directory"},
	} {
		got, ok := byName[name]
		if !ok || got.Changed != want.changed || got.Skipped != want.skipped || (got.Err != nil) != want.failed {
			t.Fatalf("%s: got %+v (present %v), want %+v", name, got, ok, want)
		}
		if want.failed && !strings.Contains(err.Error(), "instance "+name+":") {
			t.Fatalf("joined error %q does not name %s", err, name)
		}
	}
	for path, want := range map[string]string{
		defaultPath: "dev-new",
		filepath.Join(instances, "alpha", "root-helper.json"):          "dev-new",
		filepath.Join(instances, "gamma", "root-helper.json"):          "dev-old",
		filepath.Join(instances, "Upper", "root-helper.json"):          "dev-old",
		filepath.Join(instances, "default", "root-helper.json"):        "dev-old",
		filepath.Join(instances, "group-writable", "root-helper.json"): "dev-old",
		filepath.Join(elsewhere, "root-helper.json"):                   "dev-old",
	} {
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := helperprotocol.Decode[rootConfigWire](payload)
		if err != nil || wire.ExpectedBuildID != want {
			t.Fatalf("%s build = %q, %v; want %q", path, wire.ExpectedBuildID, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(instances, "delta", "root-helper.json")); !os.IsNotExist(err) {
		t.Fatalf("refresh created a configuration for delta: %v", err)
	}
}

func TestRefreshAllRootConfigBuildIDsDefaultFailureKeepsInstances(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, _ := strconv.ParseUint(current.Uid, 10, 32)
	uid := uint32(uid64)
	trust := filepath.Join(t.TempDir(), "etc")
	instances := filepath.Join(trust, "instances")
	mkdirTrusted(t, trust)
	mkdirTrusted(t, instances)
	mkdirTrusted(t, filepath.Join(instances, "alpha"))
	defaultPath := filepath.Join(trust, "root-helper.json")
	if err := os.WriteFile(defaultPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := instanceRootConfig("alpha", "nginx", nil)
	cfg.AgentUser, cfg.AgentUID, cfg.ExpectedBuildID = current.Username, uid, "dev-old"
	alphaPath := filepath.Join(instances, "alpha", "root-helper.json")
	writeRefreshFixture(t, alphaPath, cfg)

	results, err := refreshAllRootConfigBuildIDs(defaultRootConfigLocation(defaultPath), trust, "dev-new", uid, user.Lookup)
	if err == nil || !strings.Contains(err.Error(), "instance default:") {
		t.Fatalf("broken default configuration not reported: %v", err)
	}
	if len(results) != 2 || results[1].Instance != "alpha" || !results[1].Changed || results[1].Err != nil {
		t.Fatalf("results = %+v", results)
	}

	// Without an instances directory only the default is refreshed.
	if err := os.RemoveAll(instances); err != nil {
		t.Fatal(err)
	}
	writeRefreshFixture(t, defaultPath, func() RootConfig {
		cfg := instanceRootConfig(instance.Default, "nginx", nil)
		cfg.AgentUser, cfg.AgentUID, cfg.ExpectedBuildID = current.Username, uid, "dev-old"
		return cfg
	}())
	results, err = refreshAllRootConfigBuildIDs(defaultRootConfigLocation(defaultPath), trust, "dev-new", uid, user.Lookup)
	if err != nil || len(results) != 1 || !results[0].Changed {
		t.Fatalf("default-only refresh = %+v, %v", results, err)
	}
}
