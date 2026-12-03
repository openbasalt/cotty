//go:build vmtest

package e2e

import (
	"strings"
	"testing"
	"time"
)

// term_run returns as soon as the shell is back at its line editor, with
// cotty's shell integration and without it (the owner's report: a custom
// prompt ending in ❯ and no integration made every term_run wait for its
// whole timeout).

// runQuick runs a command through term_run and fails when it took longer
// than limit (the timeout is 30 s).
func runQuick(t *testing.T, c *mcpClient, cmd string, limit time.Duration, want ...string) string {
	t.Helper()
	start := time.Now()
	text := c.mustTool("term_run", map[string]any{"command": cmd, "timeout_s": 30}, want...)
	if d := time.Since(start); d > limit {
		t.Errorf("term_run %q took %s (limit %s):\n%s", cmd, d.Round(time.Millisecond), limit, indent(text))
	}
	return text
}

// TestTermRunNoIntegration: an explicit `bash --norc` gets no integration;
// prompts with ❯, one line and two lines.
func TestTermRunNoIntegration(t *testing.T) {
	p, name := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")
	p.typ("PS1='~/proj on main ❯ '\r")
	c := startMCP(t, "--session", name)
	time.Sleep(time.Second)
	text := runQuick(t, c, "echo hi-$((40+2))", 3*time.Second, "status: done", "hi-42")
	if !strings.Contains(text, "exit_code: unknown") {
		t.Errorf("exit code without integration:\n%s", indent(text))
	}
	runQuick(t, c, "cd /tmp", 3*time.Second, "status: done")
	runQuick(t, c, "sleep 1; echo slept", 4*time.Second, "status: done", "slept")
	runQuick(t, c, `PS1=$'\n~/proj on main\n❯ '`, 3*time.Second, "status: done")
	runQuick(t, c, "echo two-lines", 3*time.Second, "status: done", "two-lines")
	// A builtin that reads input is not a finished command.
	c.mustTool("term_run", map[string]any{"command": "read x", "timeout_s": 5}, "status: running")
	c.mustTool("term_type", map[string]any{"text": "answer", "enter": true}, "sent:")
	c.mustTool("term_wait", map[string]any{"for": "idle"}, "matched: true")
}

// TestTermRunIntegration: the session's default shell (bash) with cotty's
// integration: done with the exit code, promptly; a nested shell without
// integration is done too, without an exit code.
func TestTermRunIntegration(t *testing.T) {
	_, name := newSession(t, []string{"--ai"})
	c := startMCP(t, "--session", name)
	time.Sleep(2 * time.Second)
	runQuick(t, c, "true", 3*time.Second, "status: done", "exit_code: 0")
	runQuick(t, c, "(exit 3)", 3*time.Second, "status: done", "exit_code: 3")
	runQuick(t, c, "sleep 1; echo slept", 4*time.Second, "status: done", "slept", "exit_code: 0")
	runQuick(t, c, "bash --norc --noprofile", 3*time.Second, "status: done")
	text := runQuick(t, c, "echo nested", 3*time.Second, "status: done", "nested")
	if !strings.Contains(text, "exit_code: unknown") {
		t.Errorf("a nested shell's exit code came from the outer shell's marks:\n%s", indent(text))
	}
	runQuick(t, c, "exit", 3*time.Second, "status: done")
	runQuick(t, c, "false", 3*time.Second, "status: done", "exit_code: 1")
}
