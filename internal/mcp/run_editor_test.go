package mcp

import (
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

func boolp(b bool) *bool { return &b }

// TestRunDoneAtLineEditor: with a broker that reports line_editor, term_run
// is done once a shell waits at its line editor after output that followed
// the command, whatever the prompt looks like (the owner's report: a
// custom prompt and no shell integration made term_run wait for its whole
// timeout).
func TestRunDoneAtLineEditor(t *testing.T) {
	dir := t.TempDir()
	f := newFake(t, dir, "work", true)
	f.state.Shell.LineEditor = boolp(true)
	f.onType = func(f *fakeBroker, text string) {
		// A prompt the fresh-prompt heuristic does not accept: text right
		// of the cursor (a right prompt).
		f.rows = []string{"> echo hi", "hi", "> " + strings.Repeat(" ", 40) + "12:00"}
		f.cursor = proto.Cursor{Row: 2, Col: 2}
		f.seq++
	}
	c := startServer(t, &Server{Dir: dir})
	start := time.Now()
	text, isErr := c.tool("term_run", map[string]any{"command": "echo hi", "timeout_s": 10})
	if isErr || !strings.Contains(text, "status: done") || !strings.Contains(text, "exit_code: unknown") {
		t.Fatalf("run: %s", text)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("term_run took %s", d)
	}
}

// TestRunLineEditorNeedsOutput: a line editor seen before any output that
// followed the command (the shell has not read the Enter yet) is not the
// end of the command.
func TestRunLineEditorNeedsOutput(t *testing.T) {
	dir := t.TempDir()
	f := newFake(t, dir, "work", true)
	f.state.Shell.LineEditor = boolp(true)
	c := startServer(t, &Server{Dir: dir})
	text, _ := c.tool("term_run", map[string]any{"command": "echo hi", "timeout_s": 2})
	if strings.Contains(text, "status: done") {
		t.Fatalf("done without output after the command: %s", text)
	}
}

// TestRunExitCodeNeedsMarks: the exit code is reported only when the
// shell's marks moved since the command was typed; a nested shell without
// integration leaves the outer shell's old exit code in the state.
func TestRunExitCodeNeedsMarks(t *testing.T) {
	dir := t.TempDir()
	f := newFake(t, dir, "work", true)
	three := 3
	f.state.Shell = proto.Shell{Integration: true, AtPrompt: true, ExitCode: &three, Marks: 10, LineEditor: boolp(true)}
	f.onType = func(f *fakeBroker, text string) {
		f.rows = []string{"$ true", "$ ", ""}
		f.cursor = proto.Cursor{Row: 1, Col: 2}
		f.seq++
	}
	c := startServer(t, &Server{Dir: dir})
	text, _ := c.tool("term_run", map[string]any{"command": "true", "timeout_s": 5})
	if !strings.Contains(text, "status: done") || !strings.Contains(text, "exit_code: unknown") {
		t.Fatalf("stale exit code reported: %s", text)
	}
	f.mu.Lock()
	f.rows, f.cursor = []string{"$ ", "", ""}, proto.Cursor{Row: 0, Col: 2}
	f.onType = func(f *fakeBroker, text string) {
		f.rows = []string{"$ (exit 3)", "$ ", ""}
		f.cursor = proto.Cursor{Row: 1, Col: 2}
		f.state.Shell.Marks += 2 // D and A
		f.seq++
	}
	f.mu.Unlock()
	text, _ = c.tool("term_run", map[string]any{"command": "(exit 3)", "timeout_s": 5})
	if !strings.Contains(text, "status: done") || !strings.Contains(text, "exit_code: 3") {
		t.Fatalf("exit code: %s", text)
	}
}

// TestRunKeyPending: a shell at its line editor with a key sequence the
// person left open (Esc, C-x) is no place to type a command: term_run
// gets key_pending, types nothing, and does not report done although
// the line editor signal says a shell waits.
func TestRunKeyPending(t *testing.T) {
	dir := t.TempDir()
	f := newFake(t, dir, "work", true)
	f.state.Shell.LineEditor = boolp(true)
	f.state.AgentMayType = false
	f.typeErr = proto.Errorf(proto.ErrKeyPending, "the person pressed Esc at the shell prompt")
	f.onType = func(f *fakeBroker, text string) { f.seq++ }
	c := startServer(t, &Server{Dir: dir})
	text, isErr := c.tool("term_run", map[string]any{"command": "echo hi", "timeout_s": 5})
	if !isErr || !strings.Contains(text, proto.ErrKeyPending) || strings.Contains(text, "status: done") {
		t.Fatalf("term_run into an open key sequence: %s", text)
	}
	f.mu.Lock()
	typed := len(f.typed)
	f.mu.Unlock()
	if typed != 0 {
		t.Fatalf("typed %d times", typed)
	}
}
