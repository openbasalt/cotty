//go:build vmtest

package integration

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// sessionAnswers reports whether the session's broker still listens.
func sessionAnswers(name string) bool {
	c, err := net.DialTimeout("unix", socketPath(name), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// TestKillDetachedWithoutCode (issue #19): the person closed the terminal
// without noting the reattach code. `cotty new` with that name says how
// to attach or end it, attach still needs the code, a command inside a
// session (not classified as a person) cannot end it, and `cotty kill`
// from a terminal of the person ends it without the code; the name is
// free again.
func TestKillDetachedWithoutCode(t *testing.T) {
	name := "kd" + marker("")[:8]
	d := startPerson(t, "new", "-d", "--name", name, "--", "bash", "--norc", "--noprofile")
	d.waitOutput(0, "reattach code", 10*time.Second)
	d.waitExit(5 * time.Second)
	t.Cleanup(func() { killSession(name) })

	n := startPerson(t, "new", "--name", name)
	n.waitOutput(0, "already exists: attach to it with `cotty attach "+name+"`", 5*time.Second)
	n.waitOutput(0, "end it with `cotty kill "+name+"` (no code needed while nobody is attached to it)", 5*time.Second)
	n.waitExit(5 * time.Second)

	// Attach without the code: still asks for it, and refuses a wrong one.
	a := startPerson(t, "attach", name)
	a.waitOutput(0, "Reattach code", 5*time.Second)
	a.typ("00000-00000\r")
	a.waitOutput(0, "`cotty kill NAME` ends the session while nobody is attached to it", 5*time.Second)
	// Left at its code prompt (the test's cleanup ends it): a client that
	// was not admitted is not a person attached.

	// A command in another session (an agent's command, or anything that
	// runs there) is not a person: refused, the session stays.
	p, _, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	from := p.mark()
	p.typ(cottyBin(t) + " kill " + name + "; echo inner-rc=$?\r")
	p.waitOutput(from, "inner-rc=1", 10*time.Second)
	if out := p.output()[from:]; !strings.Contains(out, "not classified as a person") {
		t.Errorf("kill from inside a session: %q", out)
	}
	if !sessionAnswers(name) {
		t.Fatal("the session ended after a kill from inside another session")
	}

	// The person, from a terminal of their own: no code asked.
	k := startPerson(t, "kill", name)
	k.waitOutput(0, "cotty: session "+name+" ended", 10*time.Second)
	k.waitExit(5 * time.Second)
	if strings.Contains(k.output(), "Reattach code") {
		t.Errorf("kill asked for the code with nobody attached:\n%s", k.output())
	}
	deadline := time.Now().Add(5 * time.Second)
	for sessionAnswers(name) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if sessionAnswers(name) {
		t.Fatal("the session still answers after cotty kill")
	}
	// The name is free again.
	again := startPerson(t, "new", "-d", "--name", name, "--", "bash", "--norc", "--noprofile")
	again.waitOutput(0, "reattach code", 10*time.Second)
	again.waitExit(5 * time.Second)
}

// TestKillAttachedNeedsCode: with a person attached, `cotty kill` from
// another terminal asks for the reattach code and says why; with it, the
// session ends.
func TestKillAttachedNeedsCode(t *testing.T) {
	p, _, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	p.typ("\x1dc")
	p.waitScreen("reattach code:", 5*time.Second)
	cm := regexp.MustCompile(`reattach code: ([0-9A-Z]{5}-[0-9A-Z]{5})`).FindStringSubmatch(p.statusLine())
	if cm == nil {
		t.Fatalf("no code in the status line: %q", p.statusLine())
	}
	k := startPerson(t, "kill", name)
	k.waitOutput(0, "a person is attached to session "+name, 5*time.Second)
	k.waitOutput(0, "Reattach code", 5*time.Second)
	if !sessionAnswers(name) {
		t.Fatal("the session ended before the code was typed")
	}
	k.typ(cm[1] + "\r")
	k.waitOutput(0, "cotty: session "+name+" ended", 10*time.Second)
	k.waitExit(5 * time.Second)
	p.waitOutput(0, "[cotty session "+name+" ended]", 5*time.Second)
}

// TestHistoryEndsWithSession: the session shell's history file is
// removed when the session ends, by cotty kill or by the shell exiting;
// a new session with the same name starts with an empty history.
func TestHistoryEndsWithSession(t *testing.T) {
	name := "hs" + marker("")[:8]
	hist := filepath.Join(stateHome(), "cotty", "sessions", name, "history")
	mark := marker("HIST")
	p := startPerson(t, "new", "--name", name, "--", "bash", "--norc", "--noprofile")
	p.waitScreen("cotty:"+name, 10*time.Second)
	t.Cleanup(func() { killSession(name) })
	p.typ("PS1='$ '\r")
	from := p.mark()
	p.typ("echo " + mark + "-$((40+2))\r")
	p.waitOutput(from, mark+"-42", 5*time.Second)
	p.typ("history -a; ls " + hist + " && echo hist-written\r")
	p.waitOutput(from, "hist-written", 5*time.Second)
	p.typ("exit\r")
	p.waitOutput(0, "[cotty session "+name+" ended]", 10*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for sessionAnswers(name) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(hist); err == nil {
		t.Fatalf("%s still exists after the session ended", hist)
	}
	again := startPerson(t, "new", "--name", name, "--", "bash", "--norc", "--noprofile")
	again.waitScreen("cotty:"+name, 10*time.Second)
	again.typ("PS1='$ '\r")
	from = again.mark()
	again.typ("history | grep -c " + mark[:6] + "; echo grep-done\r")
	again.waitOutput(from, "grep-done", 5*time.Second)
	if strings.Contains(again.output()[from:], mark+"-") {
		t.Errorf("the new session recalls a command of the old one:\n%s", again.output()[from:])
	}
}

// stateHome is $XDG_STATE_HOME or ~/.local/state.
func stateHome() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state")
}
