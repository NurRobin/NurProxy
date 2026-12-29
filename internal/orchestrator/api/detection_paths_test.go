package api

import (
	"reflect"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestScrubDetectionPaths(t *testing.T) {
	tests := []struct {
		name        string
		in          models.ProxyDetection
		wantBinary  string
		wantConfig  string
		wantDropped []string
	}{
		{"distro paths kept", models.ProxyDetection{Kind: "nginx", BinaryPath: "/usr/sbin/nginx", ConfigDir: "/etc/nginx"}, "/usr/sbin/nginx", "/etc/nginx", nil},
		{"local paths kept", models.ProxyDetection{Kind: "nginx", BinaryPath: "/usr/local/bin/nginx", ConfigDir: "/etc/nginx/sites-available"}, "/usr/local/bin/nginx", "/etc/nginx/sites-available", nil},
		{"empty stays empty", models.ProxyDetection{}, "", "", nil},
		{"agent data dir binary", models.ProxyDetection{Kind: "nginx", BinaryPath: "/var/lib/nurproxy-agent/bin/nginx", ConfigDir: "/etc/nginx"}, "", "/etc/nginx", []string{"binary_path"}},
		{"traversal out of a trusted dir", models.ProxyDetection{BinaryPath: "/usr/sbin/../../tmp/nginx"}, "", "", []string{"binary_path"}},
		{"subdirectory of a trusted dir", models.ProxyDetection{BinaryPath: "/usr/sbin/x/nginx"}, "", "", []string{"binary_path"}},
		{"glob in binary", models.ProxyDetection{BinaryPath: "/usr/sbin/ngin*"}, "", "", []string{"binary_path"}},
		{"relative binary", models.ProxyDetection{BinaryPath: "nginx"}, "", "", []string{"binary_path"}},
		{"config dir outside /etc", models.ProxyDetection{ConfigDir: "/usr/sbin"}, "", "", []string{"config_dir"}},
		{"config dir /etc itself", models.ProxyDetection{ConfigDir: "/etc"}, "", "", []string{"config_dir"}},
		{"config dir traversal", models.ProxyDetection{ConfigDir: "/etc/../usr/sbin"}, "", "", []string{"config_dir"}},
		{"config dir with space", models.ProxyDetection{ConfigDir: "/etc/my nginx"}, "", "", []string{"config_dir"}},
		{"apache conf.d kept", models.ProxyDetection{Kind: "apache", ConfigDir: "/etc/httpd/conf.d"}, "", "/etc/httpd/conf.d", nil},
		{"caddy root kept", models.ProxyDetection{Kind: "caddy", ConfigDir: "/etc/caddy"}, "", "/etc/caddy", nil},
		{"caddy below root", models.ProxyDetection{Kind: "caddy", ConfigDir: "/etc/caddy/sub"}, "", "", []string{"config_dir"}},
		{"sudoers.d for caddy", models.ProxyDetection{Kind: "caddy", ConfigDir: "/etc/sudoers.d"}, "", "", []string{"config_dir"}},
		{"nginx two levels down", models.ProxyDetection{Kind: "nginx", ConfigDir: "/etc/nginx/sites-available/x"}, "", "", []string{"config_dir"}},
		{"other kind's root", models.ProxyDetection{Kind: "nginx", ConfigDir: "/etc/apache2"}, "", "", []string{"config_dir"}},
		{"unknown kind", models.ProxyDetection{ConfigDir: "/etc/nginx"}, "", "", []string{"config_dir"}},
		{"both dropped", models.ProxyDetection{BinaryPath: "/tmp/nginx", ConfigDir: "/opt/nginx/conf"}, "", "", []string{"binary_path", "config_dir"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := tt.in
			dropped := scrubDetectionPaths(&d)
			if d.BinaryPath != tt.wantBinary || d.ConfigDir != tt.wantConfig {
				t.Fatalf("got binary %q config %q, want %q %q", d.BinaryPath, d.ConfigDir, tt.wantBinary, tt.wantConfig)
			}
			if !reflect.DeepEqual(dropped, tt.wantDropped) {
				t.Fatalf("dropped = %v, want %v", dropped, tt.wantDropped)
			}
		})
	}
	if scrubDetectionPaths(nil) != nil {
		t.Fatal("nil detection must report nothing dropped")
	}
}
