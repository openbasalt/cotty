//go:build linux

package confine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The ssh hint appears when a client configuration file is owned by
// another uid (root on a real system), not when there is none or all are
// the caller's.
func TestSSHState(t *testing.T) {
	d := t.TempDir()
	if v, _ := sshState(d, os.Getuid()); v != "" {
		t.Fatalf("no config: %q", v)
	}
	if err := os.MkdirAll(filepath.Join(d, "ssh_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "ssh_config.d", "20-systemd-ssh-proxy.conf"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if v, _ := sshState(d, os.Getuid()); v != "" {
		t.Fatalf("own file: %q", v)
	}
	v, ex := sshState(d, os.Getuid()+1)
	if v == "" || !strings.Contains(ex, "Bad owner or permissions") || !strings.Contains(ex, "~/.ssh") {
		t.Fatalf("foreign owner: %q %q", v, ex)
	}
}
