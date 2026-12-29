package apache

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// remoteIPMissing reports whether the httpd config under root clearly does not
// load mod_remoteip: at least one of the usual module config files is
// readable and none of them has an active `LoadModule remoteip_module` line
// (on Debian, mods-enabled/remoteip.load). It answers false whenever it cannot
// tell, so the renderer only warns when the module is known to be absent. A
// module compiled into httpd statically is not seen; the rendered
// <IfModule remoteip_module> still works there.
func remoteIPMissing(root string) bool {
	if root == "" {
		return false
	}
	files := []string{
		filepath.Join(root, "apache2.conf"),
		filepath.Join(root, "httpd.conf"),
		filepath.Join(root, "conf", "httpd.conf"),
	}
	for _, pattern := range []string{
		filepath.Join(root, "mods-enabled", "*.load"),
		filepath.Join(root, "conf.modules.d", "*.conf"),
	} {
		matches, _ := filepath.Glob(pattern)
		files = append(files, matches...)
	}
	read := false
	for _, f := range files {
		content, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		read = true
		if loadsRemoteIP(content) {
			return false
		}
	}
	return read
}

// loadsRemoteIP reports whether a config file has an uncommented
// `LoadModule remoteip_module <path>` line.
func loadsRemoteIP(content []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.EqualFold(fields[0], "LoadModule") && fields[1] == "remoteip_module" {
			return true
		}
	}
	return false
}
