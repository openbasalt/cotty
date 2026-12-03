package broker

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/openbasalt/cotty/internal/proto"
	"github.com/openbasalt/cotty/internal/shellint"
)

// TestPrivateStateFile: with the shell integration loaded, every switch of
// private mode changes the value the hooks read, and odd means on.
func TestPrivateStateFile(t *testing.T) {
	b := testBroker(t)
	dir := t.TempDir()
	b.cfg.StateDir = dir
	b.shellint = true
	if err := shellint.WriteState(dir, 0, false); err != nil {
		t.Fatal(err)
	}
	read := func() int {
		data, err := os.ReadFile(filepath.Join(dir, shellint.StateFile))
		if err != nil {
			t.Fatal(err)
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	seen := map[int]bool{read(): true}
	for i, on := range []bool{true, false, true, false} {
		b.mu.Lock()
		b.setPrivateLocked(on)
		b.mu.Unlock()
		v := read()
		if seen[v] {
			t.Fatalf("switch %d: value %d seen before", i, v)
		}
		seen[v] = true
		if (v%2 == 1) != on {
			t.Fatalf("switch %d: value %d for on=%v", i, v, on)
		}
	}
	// Without the integration nothing is written.
	b.shellint = false
	before := read()
	b.mu.Lock()
	b.setPrivateLocked(true)
	b.mu.Unlock()
	if read() != before {
		t.Fatal("state written without the shell integration")
	}
}

// TestLineEditor: the line editor signal comes from termios and the
// foreground group, never from marks.
func TestLineEditor(t *testing.T) {
	b := testBroker(t)
	shell := 4000
	b.classifier.ShellPID = shell
	editor := ttyState{ok: true, pgid: shell}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.lineEditorLocked(editor) {
		t.Fatal("the session shell at its editor not seen")
	}
	for name, st := range map[string]ttyState{
		"canonical (a builtin reads, or the shell runs a line)": {ok: true, icanon: true, echo: true, pgid: shell},
		"echo on (read -n1)":   {ok: true, echo: true, pgid: shell},
		"another group":        {ok: true, pgid: 4100},
		"no reading":           {},
		"no foreground group":  {ok: true},
		"secret prompt lit":    {ok: true, pgid: shell, icanon: false, echo: false},
		"raw program in front": {ok: true, pgid: 4200},
	} {
		if name == "secret prompt lit" {
			b.secretRaw = true
		}
		if b.lineEditorLocked(st) {
			t.Errorf("%s: counted as a line editor", name)
		}
		b.secretRaw = false
	}
	// A nested shell: a single process running a shell binary.
	b.fgPgid = 4300
	b.fgMembers = []*proto.Program{{PID: 4300, Name: "zsh", Exe: "/usr/bin/zsh"}}
	if !b.lineEditorLocked(ttyState{ok: true, pgid: 4300}) {
		t.Error("a nested shell at its editor not seen")
	}
	b.fgMembers = []*proto.Program{{PID: 4300, Name: "python3", Exe: "/usr/bin/python3.14"}}
	if b.lineEditorLocked(ttyState{ok: true, pgid: 4300}) {
		t.Error("a REPL counted as a shell")
	}
	// A program renamed zsh is judged by its executable.
	b.fgMembers = []*proto.Program{{PID: 4300, Name: "zsh", Exe: "/usr/bin/python3.14"}}
	if b.lineEditorLocked(ttyState{ok: true, pgid: 4300}) {
		t.Error("a program named zsh counted as a shell")
	}
	b.fgMembers = []*proto.Program{{PID: 4300, Exe: "/usr/bin/bash"}, {PID: 4301, Exe: "/usr/bin/bash"}}
	if b.lineEditorLocked(ttyState{ok: true, pgid: 4300}) {
		t.Error("a group of two counted as a shell at its editor")
	}
}

// TestHistoryCovered: only the session shell, running the executable it
// started with, with cotty's hooks announced, in front.
func TestHistoryCovered(t *testing.T) {
	b := testBroker(t)
	self := os.Getpid()
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	b.classifier.ShellPID = self
	b.shellExe = exe
	front := ttyState{ok: true, pgid: self}
	check := func(want bool, why string) {
		t.Helper()
		b.mu.Lock()
		got := b.historyCoveredLocked(front)
		b.mu.Unlock()
		if got != want {
			t.Errorf("%s: covered=%v, want %v", why, got, want)
		}
	}
	b.shellint = true
	check(false, "hooks never announced")
	write(t, b.model, "\x1b]133;A\x07$ ")
	check(false, "a plain A mark")
	write(t, b.model, "\x1b]133;A;cotty=1\x07$ ")
	check(true, "integrated shell in front")
	front.pgid = self + 1
	check(false, "another job in front")
	front.pgid = self
	b.shellExe = "/usr/bin/bash-before-exec"
	check(false, "the shell ran another program in its place")
	b.shellExe = exe
	b.shellint = false
	check(false, "integration not loaded (the mark is forged)")
}

// TestPromptRowAfterPrivate (finding C): the row taint stays. A prompt
// drawn during private mode can share its row with output printed in
// private mode without a final newline, and only OSC 133 marks, which
// any program can print, would tell the two apart; so the row reads
// [private], and the command typed after the prompt with it, until the
// row is drawn again. A redraw (readline after SIGWINCH: carriage return,
// erase line, prompt) written after private mode makes it readable.
func TestPromptRowAfterPrivate(t *testing.T) {
	m := NewModel(6, 40, nil)
	defer m.Close()
	write(t, m, "\x1b]133;A;cotty=1\x07$ ")
	m.SetPrivate(true)
	write(t, m, "export TOK=hunter2-secret\r\n\x1b]133;A;cotty=1\x07$ ")
	m.SetPrivate(false)
	if !m.CursorRowPrivate() || !m.PromptAtLineStart() {
		t.Fatalf("prompt row: private %v, at line start %v", m.CursorRowPrivate(), m.PromptAtLineStart())
	}
	write(t, m, "ls")
	v := m.AgentView(0)
	if v.Rows[1] != privateText {
		t.Fatalf("row with the prompt drawn in private mode: %q", v.Rows[1])
	}
	// The shell draws its prompt again.
	write(t, m, "\r\x1b[K$ ")
	v = m.AgentView(0)
	if v.Rows[0] != privateText || v.Rows[1] != "$" {
		t.Fatalf("after the redraw: %q", v.Rows[:2])
	}
	write(t, m, "ls -la")
	if v = m.AgentView(0); v.Rows[1] != "$ ls -la" {
		t.Fatalf("command typed after the redraw: %q", v.Rows[1])
	}
	if strings.Contains(strings.Join(v.Rows, "\n"), "hunter2") {
		t.Fatal("private text readable")
	}

	// Output printed in private mode without a final newline shares the
	// prompt's row: the A mark is not at the start of the row, so the
	// broker does not ask for a redraw (readline would erase that output
	// from the person's screen); the row stays [private].
	m2 := NewModel(6, 40, nil)
	defer m2.Close()
	m2.SetPrivate(true)
	write(t, m2, "ghp_TOKENWITHOUTNEWLINE\x1b]133;A;cotty=1\x07$ ")
	m2.SetPrivate(false)
	if m2.PromptAtLineStart() {
		t.Fatal("a prompt after unterminated output counted as at the line start")
	}
	if !m2.CursorRowPrivate() {
		t.Fatal("the row with private output is not private")
	}
}
