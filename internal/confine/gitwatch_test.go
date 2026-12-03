//go:build linux

package confine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A .git that appears in a watched project is moved aside (never
// deleted: the person may have made it), a commondir is removed.
func TestWatchGitDirsQuarantine(t *testing.T) {
	proj := t.TempDir()
	gd := filepath.Join(proj, "sub")
	if err := os.Mkdir(gd, 0o700); err != nil {
		t.Fatal(err)
	}
	type hit struct{ path, moved string }
	hits := make(chan hit, 4)
	stop, err := watchGitDirs(gitWatchTargets([]string{gd}, proj), func(p, moved string) { hits <- hit{p, moved} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// Only the directory itself: the watch may move it aside before
	// anything could be created inside it.
	if err := os.Mkdir(filepath.Join(proj, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	select {
	case h := <-hits:
		if h.path != filepath.Join(proj, ".git") || !strings.HasPrefix(filepath.Base(h.moved), ".git"+quarantineSuffix) {
			t.Fatalf("hit %+v", h)
		}
		if _, err := os.Lstat(h.path); !os.IsNotExist(err) {
			t.Fatalf(".git still there: %v", err)
		}
		if fi, err := os.Stat(h.moved); err != nil || !fi.IsDir() {
			t.Fatalf("quarantined .git missing: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no hit for .git")
	}
	if err := os.WriteFile(filepath.Join(gd, "commondir"), []byte("/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case h := <-hits:
		if h.path != filepath.Join(gd, "commondir") || h.moved != "" {
			t.Fatalf("hit %+v", h)
		}
		if _, err := os.Lstat(h.path); !os.IsNotExist(err) {
			t.Fatalf("commondir still there: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no hit for commondir")
	}
	// Other names are left alone.
	if err := os.WriteFile(filepath.Join(proj, "git"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case h := <-hits:
		t.Fatalf("unexpected hit %+v", h)
	case <-time.After(200 * time.Millisecond):
	}
}

// A gitfile or a link named .git counts too, and disarm without
// quarantine removes.
func TestDisarm(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, ".git")
	if err := os.Symlink("/elsewhere", p); err != nil {
		t.Fatal(err)
	}
	q := disarm(p, true)
	if q == "" {
		t.Fatal("link not moved")
	}
	if l, err := os.Readlink(q); err != nil || l != "/elsewhere" {
		t.Fatalf("moved link %q %v", l, err)
	}
	if err := os.WriteFile(p, []byte("gitdir: /x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if q := disarm(p, false); q != "" {
		t.Fatalf("removed entry reported moved to %q", q)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if disarm(p, true) != "" {
		t.Fatal("missing entry reported moved")
	}
}
