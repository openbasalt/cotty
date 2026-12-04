//go:build vmtest

package integration

import (
	"strings"
	"testing"
	"time"
)

// TestLsInsideKeepsAgents (issue #23): `cotty ls` typed in a shared
// session does not make the session an agent host. The agent connected to
// it keeps its connection, and what was printed meanwhile is not hidden
// from it.
func TestLsInsideKeepsAgents(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	before := a.state()
	if before.Session != name {
		t.Fatalf("state: %+v", before)
	}
	from := p.mark()
	p.typ(cottyBin(t) + " ls; echo ls-done-$((40+2))\r")
	p.waitOutput(from, "ls-done-42", 10*time.Second)
	// The host scan runs every second: give it two.
	time.Sleep(2500 * time.Millisecond)
	var st struct {
		Session string `json:"session"`
	}
	if err := a.call("state", nil, &st); err != nil {
		t.Fatalf("the agent lost the session after cotty ls ran in it: %v", err)
	}
	a.waitScreen("ls-done-42", 5*time.Second)
	if txt := a.screenText(); strings.Contains(txt, "[private]") {
		t.Errorf("rows printed by cotty ls read [private] for the agent:\n%s", txt)
	}
	if !strings.Contains(p.output()[from:], name) {
		t.Errorf("cotty ls did not list the session it runs in")
	}
}
