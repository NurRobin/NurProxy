package helper

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func idleTestConfig(t *testing.T) (RootConfig, string, uint32) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, err := strconv.ParseUint(current.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := RootConfig{
		AgentID: "agent-1", HelperInstanceID: "helper-1", ExpectedBuildID: "dev-old",
		AgentUser: current.Username, AgentUID: uint32(uid64), OrchestratorKeyID: "orchestrator-1",
		OrchestratorPublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		AttestationKeyID:          "attestation-1", AttestationPrivateKeyFile: filepath.Join(dir, "attestation.key"), StoreDir: filepath.Join(dir, "store"),
		ProxyTarget:   ProxyTargetConfig{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		PackageTarget: PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "nginx"},
	}
	return cfg, dir, uint32(uid64)
}

func TestRootConfigIdleExitSeconds(t *testing.T) {
	base, dir, uid := idleTestConfig(t)
	encoded, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	valid := string(encoded)
	withField := func(raw string) string {
		return strings.TrimSuffix(valid, "}") + `,"idle_exit_seconds":` + raw + "}"
	}
	tests := []struct {
		name     string
		body     string
		rangeErr bool
		wantLoad bool
		want     time.Duration
	}{
		{name: "absent uses default", body: valid, wantLoad: true, want: DefaultIdleExit},
		{name: "null uses default", body: withField("null"), wantLoad: true, want: DefaultIdleExit},
		{name: "zero never exits", body: withField("0"), wantLoad: true, want: 0},
		{name: "five minutes", body: withField("300"), wantLoad: true, want: 5 * time.Minute},
		{name: "minimum", body: withField("10"), wantLoad: true, want: 10 * time.Second},
		{name: "maximum", body: withField("86400"), wantLoad: true, want: 24 * time.Hour},
		{name: "below minimum", rangeErr: true, body: withField("9")},
		{name: "negative", rangeErr: true, body: withField("-1")},
		{name: "above maximum", rangeErr: true, body: withField("86401")},
		{name: "fraction", body: withField("1.5")},
		{name: "string", body: withField(`"120"`)},
		{name: "duration text", body: withField(`"2m"`)},
		{name: "case variant key", body: strings.Replace(withField("120"), "idle_exit_seconds", "Idle_Exit_Seconds", 1)},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "idle-"+strconv.Itoa(i)+".json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadRootConfig(defaultRootConfigLocation(path), uid, user.Lookup)
			if (err == nil) != tc.wantLoad {
				t.Fatalf("load error = %v, want load %v", err, tc.wantLoad)
			}
			if err != nil {
				if tc.rangeErr && !strings.Contains(err.Error(), "idle_exit_seconds") {
					t.Fatalf("rejected for another reason: %v", err)
				}
				return
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			if got := cfg.IdleExit(); got != tc.want {
				t.Fatalf("IdleExit() = %v, want %v", got, tc.want)
			}
		})
	}
}

// An operator who turned idle exit off must keep that setting when an upgrade
// rewrites the file with a new build identity.
func TestRefreshRootConfigKeepsIdleExitSeconds(t *testing.T) {
	for _, value := range []*int64{nil, ptrInt64(0), ptrInt64(600)} {
		cfg, dir, uid := idleTestConfig(t)
		cfg.IdleExitSeconds = value
		path := filepath.Join(dir, "root-helper.json")
		if err := writeRootConfig(defaultRootConfigLocation(path), cfg, uid); err != nil {
			t.Fatal(err)
		}
		if changed, err := refreshRootConfigBuildID(defaultRootConfigLocation(path), "dev-new", uid, user.Lookup); err != nil || !changed {
			t.Fatalf("refresh = %v, %v", changed, err)
		}
		loaded, err := loadRootConfig(defaultRootConfigLocation(path), uid, user.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.IdleExit() != cfg.IdleExit() {
			t.Fatalf("idle exit after refresh = %v, want %v", loaded.IdleExit(), cfg.IdleExit())
		}
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if value == nil && strings.Contains(string(payload), "idle_exit_seconds") {
			t.Fatalf("default config gained an explicit idle_exit_seconds: %s", payload)
		}
	}
}

func ptrInt64(v int64) *int64 { return &v }
