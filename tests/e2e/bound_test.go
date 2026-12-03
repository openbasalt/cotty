//go:build vmtest

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitStatus waits until the person's status line satisfies ok.
func waitStatus(t *testing.T, p *person, what string, d time.Duration, ok func(string) bool) string {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		line := strings.TrimRight(p.screen()[outerRows-1], " ")
		if ok(line) {
			return line
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: status line %q", what, line)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestBoundAgentCount (review of 2026-12-03): a `cotty agent --session`
// run counts on the person's status line from its start, before its MCP
// server connects (idle), as connected after its first tool call, idle
// again when the MCP server ends while the agent runs, and is gone as
// soon as the launcher ends. A session outside its binding does not
// count it. The agent's MCP texts say that a session outside its binding
// needs --session NAME, not only sharing, and do not name it.
func TestBoundAgentCount(t *testing.T) {
	p, name := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")
	q, other := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")
	home, _ := os.UserHomeDir()
	work, err := os.MkdirTemp(home, "cotty-e2e-bound-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	logPath := filepath.Join(work, "mcp.log")
	// The agent: cotty mcp, then (after its stdin closes) a pause, as an
	// agent CLI that stopped its MCP server and still runs.
	argv := []string{cottyBin(t), "agent", "--quiet", "--no-mcp", "--session", name, "--project", work, "--",
		"/bin/sh", "-c", `"$0" mcp --log "$1"; exec sleep 600`, cottyBin(t), logPath}
	start := time.Now()
	c := startMCPCmd(t, argv, logPath)

	// No tool call yet: bound and idle.
	line := waitStatus(t, p, "bound, no tool call yet", 5*time.Second, func(l string) bool { return strings.Contains(l, "agents:1 (1 idle)") })
	t.Logf("before the first tool call (%.1fs after start): %s", time.Since(start).Seconds(), line)
	// cotty ls from a terminal (a person) has the idle count; without one
	// it is told nothing about other agents, as an agent is not.
	ls := startPerson(t, "ls")
	ls.waitOutput(0, "1 (1 idle)", 5*time.Second)
	for _, l := range strings.Split(ls.output(), "\n") {
		if strings.HasPrefix(l, name+" ") {
			t.Logf("cotty ls in a terminal: %s", strings.TrimRight(l, "\r "))
		}
	}
	if out, err := exec.Command(cottyBin(t), "ls").CombinedOutput(); err != nil || strings.Contains(string(out), "idle") {
		t.Errorf("cotty ls without a terminal: %v\n%s", err, out)
	}
	// The other session is not in its binding: not counted there.
	if l := strings.TrimRight(q.screen()[outerRows-1], " "); !strings.Contains(l, "agents:0") || strings.Contains(l, "idle") {
		t.Errorf("session outside the binding: %q", l)
	}

	// The first tool call connects it.
	c.mustTool("term_read", map[string]any{"session": name})
	line = waitStatus(t, p, "connected", 5*time.Second, func(l string) bool {
		return strings.Contains(l, "agents:1 confined") && !strings.Contains(l, "idle")
	})
	t.Logf("after the first tool call: %s", line)

	// The hint texts: the other session is shared, the binding is what is
	// missing, and its name is not given.
	text := c.mustTool("term_sessions", nil, "- "+name+":", "even when the person shares it", "--session NAME")
	if strings.Contains(text, other) {
		t.Errorf("term_sessions names a session outside the binding:\n%s", text)
	}
	text = c.wantError("term_read", map[string]any{"session": other}, "not_bound")
	mustContain(t, text, "Sharing a session does not add it", "cotty agent --session NAME")
	if strings.Contains(text, "`cotty share") {
		t.Errorf("not_bound tells the person to share:\n%s", text)
	}
	t.Logf("not_bound for a shared session outside the binding:\n%s", indent(text))

	// The MCP server ends, the agent still runs: idle again.
	_ = c.in.Close()
	line = waitStatus(t, p, "MCP server ended, agent running", 5*time.Second, func(l string) bool { return strings.Contains(l, "agents:1 (1 idle)") })
	t.Logf("MCP server ended: %s", line)

	// The launcher ends: gone.
	ended := time.Now()
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	line = waitStatus(t, p, "launcher ended", 5*time.Second, func(l string) bool {
		return strings.Contains(l, "agents:0") && !strings.Contains(l, "idle")
	})
	t.Logf("launcher ended, gone after %dms: %s", time.Since(ended).Milliseconds(), line)
}
