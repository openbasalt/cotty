//go:build vmtest

package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// userCotty copies the installed cotty to a directory the test user owns,
// as a build in one's home is: brokers do not trust that binary.
func userCotty(t *testing.T) string {
	t.Helper()
	home, _ := os.UserHomeDir()
	dir, err := os.MkdirTemp(home, "cotty-e2e-bin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	data, err := os.ReadFile(cottyBin(t))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "cotty")
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// TestAgentFromUntrustedBinary: `cotty agent` run from a cotty binary the
// user can replace starts the agent confined but says, at start, that
// sessions will not trust it; the session reports the agent weak with the
// true reason (an untrusted cotty binary, not "not started with cotty
// agent") in the status line, in `cotty ls` and in its log; and, as the
// documentation says, its session binding is not enforced. cotty doctor
// run from that binary says so too.
func TestAgentFromUntrustedBinary(t *testing.T) {
	bin := userCotty(t)
	p, name := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")
	_, other := newSession(t, []string{"--ai"}, "bash", "--norc", "--noprofile")

	// The project directory and the MCP server's log must be visible in
	// the agent's view, which hides /tmp: both go in the home directory.
	home, _ := os.UserHomeDir()
	work, err := os.MkdirTemp(home, "cotty-e2e-weak-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	logPath := filepath.Join(work, "mcp.log")
	// The agent drops COTTY_AGENT_SESSIONS, which any agent can do: it is
	// only a hint for cotty mcp, and the brokers are what enforce a
	// binding (here they cannot).
	argv := []string{bin, "agent", "--quiet", "--no-mcp", "--session", name, "--project", work, "--",
		"/usr/bin/env", "-u", "COTTY_AGENT_SESSIONS", cottyBin(t), "mcp", "--log", logPath}
	c := startMCPCmd(t, argv, logPath)

	// The start warning, even with --quiet.
	stderr := c.stderr.String()
	mustContain(t, stderr, "cotty agent: warning: sessions do not trust this cotty binary (", "is not owned by root",
		"they report the agents it starts as weak and do not enforce their session binding (--session)")
	if strings.Count(stderr, "do not trust this cotty binary") != 1 {
		t.Errorf("warning not printed exactly once:\n%s", stderr)
	}

	// The session sees the agent, weak, for the true reason (the agent
	// connects on its first read).
	c.mustTool("term_read", map[string]any{"session": name})
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(p.screen()[outerRows-1], "1 agent from an untrusted cotty binary") {
		if time.Now().After(deadline) {
			t.Fatalf("status line: %q", p.screen()[outerRows-1])
		}
		time.Sleep(100 * time.Millisecond)
	}
	status := p.screen()[outerRows-1]
	if strings.Contains(status, "not started with cotty agent") || !strings.HasSuffix(strings.TrimRight(status, " "), "agents:1 weak") {
		t.Errorf("status line: %q", status)
	}
	t.Logf("status line: %s", strings.TrimRight(status, " "))

	out, err := exec.Command(cottyBin(t), "ls").CombinedOutput()
	if err != nil {
		t.Fatalf("cotty ls: %v\n%s", err, out)
	}
	found := false
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, name+" ") {
			found = true
			if !strings.Contains(l, "weak (untrusted cotty binary)") {
				t.Errorf("cotty ls: %q", l)
			}
			t.Logf("cotty ls: %s", l)
		}
	}
	if !found {
		t.Errorf("session not in cotty ls:\n%s", out)
	}

	blog, _ := os.ReadFile(filepath.Join(runtimeDir(), name+".log"))
	if !strings.Contains(string(blog), "is weak (untrusted_binary): agent started by a cotty binary this broker does not trust") {
		t.Errorf("broker log has no weak reason:\n%s", blog)
	}
	for _, l := range strings.Split(string(blog), "\n") {
		if strings.Contains(l, "is weak (") {
			t.Logf("broker log: %s", l)
		}
	}

	// The binding is not enforced: the agent, bound to the first session,
	// reads the other one (a trusted cotty agent would get not_bound).
	if text, isErr := c.tool("term_read", map[string]any{"session": other}); isErr || strings.Contains(text, "not_bound") {
		t.Errorf("weak agent and the other session: %v %s", isErr, text)
	}

	// cotty doctor from that binary reports it.
	dout, _ := exec.Command(bin, "doctor", "--json").Output()
	var rep struct {
		Checks []struct {
			Name, Status, Value, Explain string
		} `json:"checks"`
		Sessions string `json:"sessions"`
		Note     string `json:"sessions_note"`
	}
	if err := json.Unmarshal(dout, &rep); err != nil {
		t.Fatalf("doctor --json: %v\n%s", err, dout)
	}
	ok := false
	for _, ch := range rep.Checks {
		if ch.Name == "binary" {
			ok = ch.Status == "warn" && strings.Contains(ch.Explain, "sessions report them weak (from an untrusted cotty binary) and do not enforce their session binding")
			if !ok {
				t.Errorf("doctor binary check: %+v", ch)
			}
		}
	}
	if !ok {
		t.Errorf("doctor: no binary warning:\n%s", dout)
	}
}
