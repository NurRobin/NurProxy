package nginx

import "testing"

func TestRealIPCompiled(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"debian", "nginx version: nginx/1.22.1\nbuilt with OpenSSL 3.0.9\nconfigure arguments: --with-cc-opt='-g' --with-http_realip_module --with-http_ssl_module", true},
		{"source build", "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/usr/local/nginx --with-http_ssl_module", false},
		{"prefix only", "configure arguments: --with-http_realip_module_x", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := realIPCompiled(tt.out); got != tt.want {
				t.Fatalf("realIPCompiled = %v, want %v", got, tt.want)
			}
		})
	}
	if hasRealIPModule("") {
		t.Fatal("no binary reports the realip module")
	}
}
