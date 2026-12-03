package shellint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDisabled(t *testing.T) {
	for _, c := range []struct {
		env  []string
		want bool
	}{
		{nil, false},
		{[]string{"COTTY_SHELL_INTEGRATION=1"}, false},
		{[]string{"COTTY_SHELL_INTEGRATION="}, false},
		{[]string{"COTTY_SHELL_INTEGRATION=0"}, true},
		{[]string{"COTTY_SHELL_INTEGRATION=Off"}, true},
		{[]string{"COTTY_SHELL_INTEGRATION=no"}, true},
		{[]string{"COTTY_SHELL_INTEGRATION=0", "COTTY_SHELL_INTEGRATION=1"}, false}, // the last one wins
	} {
		if got := Disabled(c.env); got != c.want {
			t.Errorf("Disabled(%q) = %v, want %v", c.env, got, c.want)
		}
	}
}

func TestDetect(t *testing.T) {
	for _, c := range []struct {
		shell string
		argv  []string
		want  Kind
		ok    bool
	}{
		{"/bin/bash", nil, Bash, true},
		{"/usr/bin/zsh", nil, Zsh, true},
		{"/usr/bin/fish", nil, "", false},
		{"/bin/sh", nil, "", false},
		{"/bin/bash", []string{"zsh"}, Zsh, true},
		{"/bin/zsh", []string{"/bin/bash"}, Bash, true},
		{"/bin/bash", []string{"bash", "--norc"}, "", false},
		{"/bin/bash", []string{"zsh", "-f"}, "", false},
		{"/bin/bash", []string{"python3"}, "", false},
	} {
		got, ok := Detect(c.shell, c.argv)
		if got != c.want || ok != c.ok {
			t.Errorf("Detect(%q, %q) = %q %v, want %q %v", c.shell, c.argv, got, ok, c.want, c.ok)
		}
	}
}

func TestPrepareBash(t *testing.T) {
	dir := t.TempDir()
	env := []string{"HOME=/home/x", "ENV=/home/x/.shinit", "POSIXLY_CORRECT=1"}
	l, err := Prepare(Bash, dir, "/usr/bin/cotty", env)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Args) != 1 || l.Args[0] != "--posix" {
		t.Fatalf("args %q", l.Args)
	}
	file := filepath.Join(dir, "shell", "bash.sh")
	want := map[string]string{"ENV": file, "COTTY_BASH_ENV": "/home/x/.shinit", "COTTY_BASH_POSIXLY_CORRECT": "1",
		"COTTY_SHELLINT_BIN": "/usr/bin/cotty", "HOME": "/home/x"}
	for k, v := range want {
		if got, ok := lookup(l.Env, k); !ok || got != v {
			t.Errorf("%s=%q (set %v), want %q", k, got, ok, v)
		}
	}
	if n := strings.Count(strings.Join(l.Env, "\n"), "ENV="); n != 2 { // ENV and COTTY_BASH_ENV
		t.Errorf("ENV set %d times: %q", n, l.Env)
	}
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), "set +o posix") {
		t.Fatalf("script: %v", err)
	}
	for _, p := range []string{filepath.Join(dir, "shell"), file} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s mode %v", p, fi.Mode())
		}
	}
	// Without ENV or POSIXLY_CORRECT nothing is recorded to give back.
	l, err = Prepare(Bash, dir, "", []string{"HOME=/home/x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"COTTY_BASH_ENV", "COTTY_BASH_POSIXLY_CORRECT", "COTTY_SHELLINT_BIN"} {
		if _, ok := lookup(l.Env, k); ok {
			t.Errorf("%s set without reason", k)
		}
	}
}

func TestPrepareZsh(t *testing.T) {
	dir := t.TempDir()
	l, err := Prepare(Zsh, dir, "/usr/bin/cotty", []string{"ZDOTDIR=/home/x/.config/zsh"})
	if err != nil {
		t.Fatal(err)
	}
	zdir := filepath.Join(dir, "shell", "zsh")
	if v, _ := lookup(l.Env, "ZDOTDIR"); v != zdir {
		t.Errorf("ZDOTDIR=%q", v)
	}
	if v, _ := lookup(l.Env, "COTTY_ZSH_ZDOTDIR"); v != "/home/x/.config/zsh" {
		t.Errorf("COTTY_ZSH_ZDOTDIR=%q", v)
	}
	for _, f := range []string{".zshenv", "cotty.zsh"} {
		if _, err := os.Stat(filepath.Join(zdir, f)); err != nil {
			t.Error(err)
		}
	}
	// An unset ZDOTDIR stays unset for the person's files.
	l, err = Prepare(Zsh, dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lookup(l.Env, "COTTY_ZSH_ZDOTDIR"); ok {
		t.Error("COTTY_ZSH_ZDOTDIR set for an unset ZDOTDIR")
	}
}

func TestWriteState(t *testing.T) {
	dir := t.TempDir()
	read := func() string {
		b, err := os.ReadFile(filepath.Join(dir, StateFile))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	steps := []struct {
		n    int64
		on   bool
		want string
	}{{0, false, "0"}, {1, true, "3"}, {1, false, "2"}, {2, true, "5"}, {2, false, "4"}}
	last := -1
	for _, s := range steps {
		if err := WriteState(dir, s.n, s.on); err != nil {
			t.Fatal(err)
		}
		got := read()
		if got != s.want {
			t.Fatalf("WriteState(%d, %v) = %s, want %s", s.n, s.on, got, s.want)
		}
		v := 0
		for _, c := range got {
			v = v*10 + int(c-'0')
		}
		// Every switch after the first write changes the value, and odd
		// means on.
		if last >= 0 && v == last {
			t.Fatalf("value did not change at a switch: %d", v)
		}
		if (v%2 == 1) != s.on {
			t.Fatalf("parity of %d does not tell on=%v", v, s.on)
		}
		last = v
	}
	fi, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

func TestScrubLines(t *testing.T) {
	for _, c := range []struct {
		name, data, entry, want string
		ok                      bool
	}{
		{"last line", "ls\necho SECRET\n", "echo SECRET", "ls\n", true},
		{"last occurrence only", "echo X\nls\necho X\n", "echo X", "echo X\nls\n", true},
		{"lines after it", "ls\necho SECRET\npwd\n", "echo SECRET", "ls\npwd\n", true},
		{"timestamp goes too", "#1700000000\nls\n#1700000001\necho SECRET\n", "echo SECRET", "#1700000000\nls\n", true},
		{"multi-line entry", "ls\nfor i in 1; do\necho SECRET\ndone\n", "for i in 1; do\necho SECRET\ndone", "ls\n", true},
		{"no trailing newline", "ls\necho SECRET", "echo SECRET", "ls", true},
		{"only line", "echo SECRET\n", "echo SECRET", "", true},
		{"absent", "ls\npwd\n", "echo SECRET", "", false},
		{"prefix is not a match", "echo SECRET2\n", "echo SECRET", "", false},
		{"empty file", "", "x", "", false},
	} {
		got, ok := scrubLines([]byte(c.data), c.entry)
		if ok != c.ok || ok && string(got) != c.want {
			t.Errorf("%s: got %q %v, want %q %v", c.name, got, ok, c.want, c.ok)
		}
	}
	// Outside the window at the end of the file: left alone.
	old := "echo SECRET\n" + strings.Repeat("ls\n", scrubWindow+5)
	if _, ok := scrubLines([]byte(old), "echo SECRET"); ok {
		t.Error("an entry far from the end was removed")
	}
}

func TestScrubHistory(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real_history")
	if err := os.WriteFile(real, []byte("ls\necho SECRET\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "history")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	// Written before the line was accepted: nothing to do.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(real, old, old); err != nil {
		t.Fatal(err)
	}
	if ok, err := ScrubHistory(link, "echo SECRET", time.Now()); ok || err != nil {
		t.Fatalf("old file scrubbed: %v %v", ok, err)
	}
	now := time.Now()
	if err := os.Chtimes(real, now, now); err != nil {
		t.Fatal(err)
	}
	ok, err := ScrubHistory(link, "echo SECRET", now)
	if !ok || err != nil {
		t.Fatalf("not scrubbed: %v %v", ok, err)
	}
	data, _ := os.ReadFile(real)
	if string(data) != "ls\n" {
		t.Fatalf("file %q", data)
	}
	fi, _ := os.Lstat(link)
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symbolic link was replaced")
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	if ok, err := ScrubHistory(filepath.Join(dir, "none"), "x", time.Time{}); ok || err != nil {
		t.Errorf("missing file: %v %v", ok, err)
	}
	if ok, _ := ScrubHistory(link, "", time.Time{}); ok {
		t.Error("empty entry scrubbed something")
	}
}
