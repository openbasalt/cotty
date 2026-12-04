//go:build vmtest

package e2e

import (
	"strings"
	"testing"
	"time"
)

// TestMCPRunWrappedCommand (issue #22): a command the line editor wraps
// with a space in the last column. term_run's output starts after the
// whole typed command, and last_command keeps the space at the wrap.
func TestMCPRunWrappedCommand(t *testing.T) {
	pw := password(t)
	p, name := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")
	// A prompt 105 columns wide with OSC 133 marks: the command's space at
	// index 4 lands in the last column (110).
	prompt := strings.Repeat("p", 103) + "$ "
	p.typ("PS1=$'\\[\\e]133;A\\a\\]" + prompt + "\\[\\e]133;B\\a\\]'; PS0=$'\\e]133;C\\a'\r")
	time.Sleep(2 * time.Second)

	c := startMCP(t)
	cmd := "sudo -k; sudo -v && echo ran-$((40+2))"
	text := c.mustTool("term_run", map[string]any{"session": name, "command": cmd, "timeout_s": 20},
		"status: secret_prompt")
	// The output section only: the state below it holds last_command.
	out := text[strings.Index(text, "--- output"):]
	if i := strings.Index(out, "next_cursor"); i >= 0 {
		out = out[:i]
	}
	if strings.Contains(out, "-k; sudo -v") {
		t.Errorf("the wrapped part of the command came back as output:\n%s", text)
	}
	if !strings.Contains(text, `last command "sudo -k; sudo -v && echo ran-$((40+2))"`) {
		t.Errorf("last_command does not keep the typed text:\n%s", text)
	}
	id := c.startTool("term_wait", map[string]any{"session": name, "for": "secret_ended", "timeout_s": 60})
	time.Sleep(500 * time.Millisecond)
	p.typeSlowly(pw)
	p.typ("\r")
	if text, isErr := toolText(t, c.recv(id)); isErr || !strings.Contains(text, "matched: true") {
		t.Fatalf("term_wait secret_ended:\n%s", text)
	}
	c.mustTool("term_wait", map[string]any{"session": name, "for": "regex", "pattern": `ran-42`, "timeout_s": 15}, "matched: true")
	assertNoLeak(t, c, pw)
}
