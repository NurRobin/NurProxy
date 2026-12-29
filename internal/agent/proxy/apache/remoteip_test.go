package apache

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoteIPMissing(t *testing.T) {
	write := func(t *testing.T, root, rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"nothing readable", nil, false},
		{"debian enabled", map[string]string{"apache2.conf": "IncludeOptional mods-enabled/*.load\n", "mods-enabled/remoteip.load": "LoadModule remoteip_module /usr/lib/apache2/modules/mod_remoteip.so\n"}, false},
		{"debian not enabled", map[string]string{"apache2.conf": "IncludeOptional mods-enabled/*.load\n", "mods-enabled/proxy.load": "LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so\n"}, true},
		{"rhel base", map[string]string{"conf/httpd.conf": "Include conf.modules.d/*.conf\n", "conf.modules.d/00-base.conf": "LoadModule remoteip_module modules/mod_remoteip.so\n"}, false},
		{"alpine commented", map[string]string{"httpd.conf": "#LoadModule remoteip_module modules/mod_remoteip.so\nLoadModule proxy_module modules/mod_proxy.so\n"}, true},
		{"alpine loaded", map[string]string{"httpd.conf": "  loadmodule remoteip_module modules/mod_remoteip.so\n"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tt.files {
				write(t, root, rel, content)
			}
			if got := remoteIPMissing(root); got != tt.want {
				t.Fatalf("remoteIPMissing = %v, want %v", got, tt.want)
			}
		})
	}
	if remoteIPMissing("") {
		t.Fatal("empty root reported missing")
	}
}
