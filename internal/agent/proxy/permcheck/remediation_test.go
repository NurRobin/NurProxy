package permcheck

import (
	"strings"
	"testing"
)

func TestBuildRemediation_table(t *testing.T) {
	tests := []struct {
		name string
		opts RemediationOptions

		wantSteps       int    // number of steps expected
		wantNoWriteStep bool   // step 1 (group/ownership) omitted
		wantNoSudoers   bool   // SudoersLine empty + step 2 omitted
		wantSudoersLine string // exact expected sudoers line (when not empty)
		wantContains    []string
		wantNotContains []string
	}{
		{
			name: "nginx absolute commands with dirs",
			opts: RemediationOptions{
				Backend:   "nginx",
				User:      "nurproxy",
				Dirs:      []string{"/etc/nginx/sites-available", "/etc/nginx/sites-enabled"},
				TestCmd:   "/usr/sbin/nginx -t",
				ReloadCmd: "/usr/sbin/nginx -s reload",
			},
			wantSteps:       2,
			wantSudoersLine: "nurproxy ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload",
			wantContains: []string{
				"sudo groupadd -f nurproxy",
				"sudo usermod -aG nurproxy nurproxy",
				"sudo chgrp -R nurproxy /etc/nginx/sites-available",
				"sudo chmod -R g+w /etc/nginx/sites-available",
				"sudo chmod g+s /etc/nginx/sites-available",
				"sudo chgrp -R nurproxy /etc/nginx/sites-enabled",
				"sudo chmod g+s /etc/nginx/sites-enabled",
				"echo 'nurproxy ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload' > \"$f\"",
				"sudo visudo -cf \"$f\" && sudo install -m 0440 -o root -g root \"$f\" /etc/sudoers.d/nurproxy-agent",
			},
			wantNotContains: []string{"# note:"},
		},
		{
			name: "apache custom group conf.d single dir",
			opts: RemediationOptions{
				Backend:   "apache",
				User:      "www-data",
				Group:     "webadmins",
				Dirs:      []string{"/etc/httpd/conf.d"},
				TestCmd:   "/usr/sbin/apachectl configtest",
				ReloadCmd: "/usr/sbin/apachectl graceful",
			},
			wantSteps:       2,
			wantSudoersLine: "www-data ALL=(root) NOPASSWD: /usr/sbin/apachectl configtest, /usr/sbin/apachectl graceful",
			wantContains: []string{
				"sudo groupadd -f webadmins",
				"sudo usermod -aG webadmins www-data",
				"sudo chgrp -R webadmins /etc/httpd/conf.d",
				"sudo chmod g+s /etc/httpd/conf.d",
			},
			// The default "nurproxy" group must not leak in when a custom group is set
			// (the sudoers drop-in path legitimately contains "nurproxy", so we assert
			// on the group-grant commands specifically).
			wantNotContains: []string{"groupadd -f nurproxy", "-aG nurproxy"},
		},
		{
			name: "no dirs omits the write step",
			opts: RemediationOptions{
				Backend:   "nginx",
				User:      "nurproxy",
				TestCmd:   "/usr/sbin/nginx -t",
				ReloadCmd: "/usr/sbin/nginx -s reload",
			},
			wantSteps:       1,
			wantNoWriteStep: true,
			wantSudoersLine: "nurproxy ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload",
		},
		{
			name: "no commands omits the sudoers step",
			opts: RemediationOptions{
				Backend: "nginx",
				User:    "nurproxy",
				Dirs:    []string{"/etc/nginx/sites-available"},
			},
			wantSteps:     1,
			wantNoSudoers: true,
		},
		{
			name:          "empty opts yields nothing",
			opts:          RemediationOptions{},
			wantSteps:     0,
			wantNoSudoers: true,
		},
		{
			name: "bare command path emits a note",
			opts: RemediationOptions{
				Backend:   "nginx",
				User:      "nurproxy",
				Dirs:      []string{"/etc/nginx/sites-available"},
				TestCmd:   "nginx -t",
				ReloadCmd: "nginx -s reload",
			},
			wantSteps:       2,
			wantSudoersLine: "nurproxy ALL=(root) NOPASSWD: nginx -t, nginx -s reload",
			wantContains: []string{
				`# note: use absolute paths in the sudoers line for: nginx`,
			},
		},
		{
			name: "only reload command still builds sudoers line",
			opts: RemediationOptions{
				Backend:   "nginx",
				User:      "nurproxy",
				ReloadCmd: "/usr/sbin/nginx -s reload",
			},
			wantSteps:       1,
			wantNoWriteStep: true,
			wantSudoersLine: "nurproxy ALL=(root) NOPASSWD: /usr/sbin/nginx -s reload",
		},
		{
			name: "empty group defaults to nurproxy",
			opts: RemediationOptions{
				Backend: "nginx",
				User:    "agent",
				Dirs:    []string{"/etc/nginx/sites-available"},
			},
			wantSteps:     1,
			wantNoSudoers: true,
			wantContains:  []string{"sudo groupadd -f nurproxy"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rem := BuildRemediation(tt.opts)

			if len(rem.Steps) != tt.wantSteps {
				t.Fatalf("steps = %d, want %d (%+v)", len(rem.Steps), tt.wantSteps, rem.Steps)
			}

			if tt.wantNoSudoers {
				if rem.SudoersLine != "" {
					t.Fatalf("expected empty SudoersLine, got %q", rem.SudoersLine)
				}
			} else if rem.SudoersLine != tt.wantSudoersLine {
				t.Fatalf("SudoersLine = %q, want %q", rem.SudoersLine, tt.wantSudoersLine)
			}

			joined := allCommands(rem)
			for _, want := range tt.wantContains {
				if !strings.Contains(joined, want) {
					t.Fatalf("commands missing %q\n--- got ---\n%s", want, joined)
				}
			}
			for _, notWant := range tt.wantNotContains {
				if strings.Contains(joined, notWant) {
					t.Fatalf("commands unexpectedly contain %q\n--- got ---\n%s", notWant, joined)
				}
			}

			// Write step, when present, must be ordered before the sudoers step.
			if !tt.wantNoWriteStep && tt.wantSteps == 2 {
				if !strings.Contains(rem.Steps[0].Title, "writable") {
					t.Fatalf("step 0 should be the writable/group step, got %q", rem.Steps[0].Title)
				}
				if !strings.Contains(rem.Steps[1].Title, "scoped sudoers") {
					t.Fatalf("step 1 should be the scoped sudoers step, got %q", rem.Steps[1].Title)
				}
			}
		})
	}
}

func TestBuildRemediation_sudoersInstallIsScopedAndValidated(t *testing.T) {
	rem := BuildRemediation(RemediationOptions{
		User:      "nurproxy",
		TestCmd:   "/usr/sbin/nginx -t",
		ReloadCmd: "/usr/sbin/nginx -s reload",
	})
	cmds := allCommands(rem)
	// Never blanket sudo: the line must scope to exactly the two commands.
	if strings.Contains(rem.SudoersLine, "ALL=(ALL)") || strings.Contains(rem.SudoersLine, "NOPASSWD: ALL") {
		t.Fatalf("sudoers line must be scoped, not blanket: %q", rem.SudoersLine)
	}
	// The file is checked before it lands in /etc/sudoers.d, never after.
	if !strings.Contains(cmds, `sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" /etc/sudoers.d/nurproxy-agent`) {
		t.Fatalf("install must validate with visudo -cf before installing with mode 0440: %s", cmds)
	}
	if strings.Contains(cmds, "tee /etc/sudoers.d") {
		t.Fatalf("the drop-in must not be written before visudo accepts it: %s", cmds)
	}
}

func TestBuildRemediation_deterministic(t *testing.T) {
	opts := RemediationOptions{
		User:      "nurproxy",
		Dirs:      []string{"/etc/nginx/sites-available", "/etc/nginx/sites-enabled"},
		TestCmd:   "/usr/sbin/nginx -t",
		ReloadCmd: "/usr/sbin/nginx -s reload",
	}
	a := BuildRemediation(opts)
	b := BuildRemediation(opts)
	if allCommands(a) != allCommands(b) || a.SudoersLine != b.SudoersLine {
		t.Fatalf("BuildRemediation is not deterministic")
	}
}

// TestBuildRemediation_systemdRoot: a root agent under systemd gets ONLY the
// ReadWritePaths drop-in — group ownership and sudo never apply to root.
func TestBuildRemediation_systemdRoot(t *testing.T) {
	rem := BuildRemediation(RemediationOptions{
		Backend:    "nginx",
		RunAsRoot:  true,
		InitSystem: InitSystemdName,
		UnitName:   "nurproxy-agent.service",
		Dirs:       []string{"/etc/nginx/sites-available"},
		TestCmd:    "/usr/sbin/nginx -t",
		ReloadCmd:  "/usr/sbin/nginx -s reload",
	})
	if len(rem.Steps) != 1 {
		t.Fatalf("root+systemd should yield exactly the drop-in step, got %d: %+v", len(rem.Steps), rem.Steps)
	}
	if rem.SudoersLine != "" {
		t.Errorf("root agent should get no sudoers line, got %q", rem.SudoersLine)
	}
	all := allCommands(rem)
	for _, want := range []string{
		"mkdir -p /etc/systemd/system/nurproxy-agent.service.d",
		"ReadWritePaths=",
		"-/etc/nginx/sites-available", // the failed dir is covered, optionalized
		"-/var/log/nginx",             // plus the default proxy log/runtime trees
		"CAP_DAC_OVERRIDE",            // root needs it to read keys / write logs
		"CAP_CHOWN",                   // nginx -t chowns its temp dirs (#130)
		"AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN",
		"systemctl daemon-reload",
		"systemctl restart nurproxy-agent.service",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("drop-in step missing %q\n%s", want, all)
		}
	}
	for _, notWant := range []string{"groupadd", "usermod", "sudoers.d"} {
		if strings.Contains(all, notWant) {
			t.Errorf("root remediation should not contain %q\n%s", notWant, all)
		}
	}
}

// TestBuildRemediation_systemdNonRoot: an unprivileged agent under systemd needs
// BOTH the sandbox drop-in (to open the read-only mount) AND the group + sudoers
// grants (DAC write + reload privilege).
func TestBuildRemediation_systemdNonRoot(t *testing.T) {
	rem := BuildRemediation(RemediationOptions{
		Backend:    "nginx",
		User:       "nurproxy",
		InitSystem: InitSystemdName,
		UnitName:   "nurproxy-agent", // no .service suffix → normalized
		Dirs:       []string{"/etc/nginx/sites-available"},
		TestCmd:    "/usr/sbin/nginx -t",
		ReloadCmd:  "/usr/sbin/nginx -s reload",
	})
	if len(rem.Steps) != 3 {
		t.Fatalf("non-root systemd should yield drop-in + group + sudoers (3 steps), got %d", len(rem.Steps))
	}
	all := allCommands(rem)
	for _, want := range []string{
		"mkdir -p /etc/systemd/system/nurproxy-agent.service.d", // .service appended
		"sudo groupadd -f nurproxy",
		"sudo chgrp -R nurproxy /etc/nginx/sites-available",
		"install -m 0440 -o root -g root \"$f\" /etc/sudoers.d/nurproxy-agent",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("non-root systemd remediation missing %q\n%s", want, all)
		}
	}
	if rem.SudoersLine == "" {
		t.Error("non-root agent should still get the scoped sudoers line")
	}
	// A non-root agent must NOT be handed CAP_DAC_OVERRIDE — it gets group
	// ownership + readable certs instead, not a capability that re-roots it.
	if strings.Contains(all, "CAP_DAC_OVERRIDE") {
		t.Errorf("non-root remediation should not grant CAP_DAC_OVERRIDE\n%s", all)
	}
}

// TestBuildRemediation_systemdCustomWritePaths: a caller may supply backend-
// specific paths instead of the default set.
func TestBuildRemediation_systemdCustomWritePaths(t *testing.T) {
	rem := BuildRemediation(RemediationOptions{
		Backend:           "nginx",
		RunAsRoot:         true,
		InitSystem:        InitSystemdName,
		SandboxWritePaths: []string{"-/srv/nginx", "-/var/log/nginx"},
	})
	all := allCommands(rem)
	if !strings.Contains(all, "ReadWritePaths=-/srv/nginx -/var/log/nginx") {
		t.Errorf("custom SandboxWritePaths not honored\n%s", all)
	}
	if strings.Contains(all, "-/etc/nginx ") {
		t.Errorf("default paths should not leak when custom ones are given\n%s", all)
	}
}

func TestBuildRemediation_emptyDirEntriesIgnored(t *testing.T) {
	rem := BuildRemediation(RemediationOptions{
		User: "nurproxy",
		Dirs: []string{"", "  ", ""},
	})
	if len(rem.Steps) != 0 {
		t.Fatalf("all-empty dirs should omit the write step, got %+v", rem.Steps)
	}
}

func allCommands(rem Remediation) string {
	var sb strings.Builder
	for _, s := range rem.Steps {
		sb.WriteString(s.Title)
		sb.WriteString("\n")
		for _, c := range s.Commands {
			sb.WriteString(c)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// TestBuildRemediation_namedInstance: a named instance's grant uses its own
// group and sudoers drop-in, so installing it never overwrites the default
// instance's /etc/sudoers.d/nurproxy-agent or joins the shared group. The
// default instance and an invalid name keep the shared ones.
func TestBuildRemediation_namedInstance(t *testing.T) {
	base := RemediationOptions{
		Backend:   "nginx",
		User:      "nurproxy-edge2",
		Dirs:      []string{"/etc/nginx/nurproxy-edge2/conf.d"},
		TestCmd:   "/usr/sbin/nginx -t",
		ReloadCmd: "/usr/sbin/nginx -s reload",
	}
	for _, tt := range []struct {
		instance, group, sudoers string
	}{
		{"edge2", "nurproxy-edge2", "/etc/sudoers.d/nurproxy-agent-edge2"},
		{"", "nurproxy", "/etc/sudoers.d/nurproxy-agent"},
		{"default", "nurproxy", "/etc/sudoers.d/nurproxy-agent"},
		{"../evil", "nurproxy", "/etc/sudoers.d/nurproxy-agent"},
	} {
		opts := base
		opts.Instance = tt.instance
		rem := BuildRemediation(opts)
		if rem.SudoersFile != tt.sudoers {
			t.Errorf("instance %q: SudoersFile = %q, want %q", tt.instance, rem.SudoersFile, tt.sudoers)
		}
		cmds := allCommands(rem)
		for _, want := range []string{
			"sudo groupadd -f " + tt.group + "\n",
			"sudo usermod -aG " + tt.group + " nurproxy-edge2",
			"sudo chgrp -R " + tt.group + " /etc/nginx/nurproxy-edge2/conf.d",
			`sudo install -m 0440 -o root -g root "$f" ` + tt.sudoers + "\n",
		} {
			if !strings.Contains(cmds+"\n", want) {
				t.Errorf("instance %q: missing %q in:\n%s", tt.instance, want, cmds)
			}
		}
	}
	// An explicit group still wins over the instance's.
	opts := base
	opts.Instance, opts.Group = "edge2", "webadmins"
	if cmds := allCommands(BuildRemediation(opts)); !strings.Contains(cmds, "sudo groupadd -f webadmins") {
		t.Errorf("explicit group ignored:\n%s", cmds)
	}
}
