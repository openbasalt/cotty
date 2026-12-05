package mcp

import (
	"strings"
	"testing"

	"github.com/openbasalt/cotty/internal/proto"
)

// TestStateTextRunning: the exit code shown is never the previous
// command's while the named command still runs (term_run of `sudo -k
// true` waiting for a password read "exit code 0").
func TestStateTextRunning(t *testing.T) {
	zero := 0
	no, yes := false, true
	st := proto.State{Shell: proto.Shell{Integration: true, LastCommand: "sudo -k true", ExitCode: nil, Running: true, LineEditor: &no}}
	s := stateText(st)
	if !strings.Contains(s, `last command "sudo -k true", exit code none yet (still running)`) {
		t.Fatalf("running: %s", s)
	}
	// From a broker without Running, which kept the old code: the
	// kernel's view (not at the line editor, not at a prompt) says it runs.
	st.Shell.Running, st.Shell.ExitCode = false, &zero
	if s := stateText(st); !strings.Contains(s, "still running") || strings.Contains(s, "exit code 0") {
		t.Fatalf("older broker, running: %s", s)
	}
	// Finished, back at the prompt: the code.
	st.Shell.AtPrompt, st.Shell.LineEditor = true, &yes
	if s := stateText(st); !strings.Contains(s, "exit code 0") {
		t.Fatalf("finished: %s", s)
	}
}

// TestStateTextRoot (issue #21): agents are told when the foreground job
// runs as root.
func TestStateTextRoot(t *testing.T) {
	st := proto.State{Foreground: &proto.Program{PID: 9, Name: "sudo", Root: true}}
	if s := stateText(st); !strings.Contains(s, "foreground program: sudo (pid 9), runs as root") {
		t.Fatalf("root: %s", s)
	}
	st.Foreground.Root = false
	if s := stateText(st); strings.Contains(s, "root") {
		t.Fatalf("not root: %s", s)
	}
}
