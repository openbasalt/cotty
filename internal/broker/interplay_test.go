package broker

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
	"github.com/openbasalt/cotty/internal/shellint"
)

// Tests for the places where the shell integration (shellint, private
// state, prompt redraw, line editor signal) and the agent scope (hosting,
// key sequences) meet.

// readPrivateState returns the value the shell hooks read.
func readPrivateState(t *testing.T, dir string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, shellint.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("state %q: %v", data, err)
	}
	return v
}

// TestHostingKeepsPrivateState: a session that runs an agent is hidden
// from agents like private mode, but it is not private mode: the value
// the shell hooks read does not change, so the hooks keep the history
// lines typed meanwhile (the person's commands around the agent), and the
// status line does not claim private mode. Private mode switched while
// the agent runs still reaches the hooks.
func TestHostingKeepsPrivateState(t *testing.T) {
	b := testBroker(t)
	dir := t.TempDir()
	b.cfg.StateDir = dir
	b.shellint = true
	if err := shellint.WriteState(dir, 0, false); err != nil {
		t.Fatal(err)
	}
	before := readPrivateState(t, dir)
	b.setHosting(true, "test")
	if v := readPrivateState(t, dir); v != before {
		t.Fatalf("hosting changed the private state: %d -> %d", before, v)
	}
	b.mu.Lock()
	st := b.statusLocked()
	b.mu.Unlock()
	if st.Private || !st.HostsAgent {
		t.Errorf("hosting: private %v, hosts_agent %v", st.Private, st.HostsAgent)
	}
	// Private mode on and off while the agent runs: the hooks see both.
	b.mu.Lock()
	b.setPrivateLocked(true)
	b.mu.Unlock()
	on := readPrivateState(t, dir)
	if on%2 != 1 || on == before {
		t.Fatalf("private mode during hosting: state %d", on)
	}
	b.setHosting(false, "")
	if v := readPrivateState(t, dir); v != on {
		t.Fatalf("the end of hosting changed the private state: %d -> %d", on, v)
	}
	b.mu.Lock()
	b.setPrivateLocked(false)
	b.mu.Unlock()
	if v := readPrivateState(t, dir); v%2 != 0 {
		t.Fatalf("private mode off: state %d", v)
	}
}

// waitRedraws waits up to d for the number of redraws to reach want.
func waitRedraws(b *Broker, want int64, d time.Duration) int64 {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if n := b.redraws.Load(); n >= want {
			return n
		}
	}
	return b.redraws.Load()
}

// TestRedrawAfterHosting: the prompt the shell drew when a hosted agent
// exited reads [private] like the agent's output; once the session stops
// hosting, the integrated shell at an empty prompt is asked to draw it
// again, as after private mode. No redraw while the session still hosts
// an agent or while a key sequence is open at the line editor.
func TestRedrawAfterHosting(t *testing.T) {
	b, _ := standInShell(t)
	// zsh: the redraw is a SIGWINCH to the shell, which the stand-in
	// (sleep) ignores.
	b.shellint, b.shellKind = true, shellint.Zsh
	write(t, b.model, "\x1b]133;A;cotty=1\x07$ cotty agent -- claude\r\n")
	b.setHosting(true, "test")
	write(t, b.model, "HOSTED-CONVERSATION\r\n\x1b]133;A;cotty=1\x07$ ")
	// Still hosting: nothing to redraw (the row would stay hidden).
	b.redrawAfterPrivate()
	if n := b.redraws.Load(); n != 0 {
		t.Fatalf("redraw asked while hosting: %d", n)
	}
	b.setHosting(false, "")
	if n := waitRedraws(b, 1, 2*time.Second); n != 1 {
		t.Fatalf("redraws after the hosted agent ended: %d, want 1", n)
	}

	// An open key sequence: no redraw.
	b.setHosting(true, "test")
	write(t, b.model, "MORE\r\n\x1b]133;A;cotty=1\x07$ ")
	b.mu.Lock()
	b.keys.feed([]byte{0x1b}, nil)
	b.mu.Unlock()
	b.setHosting(false, "")
	time.Sleep(200 * time.Millisecond)
	if n := b.redraws.Load(); n != 1 {
		t.Fatalf("redraw asked while a key sequence was open: %d", n)
	}
}

// TestEnterClosesKeySeq: the prompt redraw after private mode or hosting
// is asked for only when the last input ended with an Enter; that Enter
// also closes every key sequence, so the redraw never meets an open one.
func TestEnterClosesKeySeq(t *testing.T) {
	for _, open := range []string{"\x1b", "\x1b5", "\x1b-", "\x1b[", "\x1b[1;", "\x1bO", "\x18", "\x1d", "\x1b\x1d"} {
		for _, enter := range []string{"\r", "\n"} {
			var k keySeq
			k.feed([]byte(open), nil)
			if _, _, ok := k.pending(); !ok {
				t.Fatalf("%q: not pending", open)
			}
			k.feed([]byte(enter), nil)
			if name, _, ok := k.pending(); ok {
				t.Errorf("%q then %q: still pending (%s)", open, enter, name)
			}
		}
	}
}

// TestLineEditorWithKeyPending: while the person's key sequence is open
// the shell is still at its line editor (the kernel says so), but agents
// may not type; the state says both.
func TestLineEditorWithKeyPending(t *testing.T) {
	b, tty := standInShell(t)
	b.personInput([]byte{0x1b})
	_ = drainTTY(t, tty, 50*time.Millisecond)
	b.mu.Lock()
	b.lastPersonInput = time.Now().Add(-time.Minute)
	s := b.liveStateLocked()
	st := b.statusLocked()
	b.mu.Unlock()
	if s.Shell.LineEditor == nil || !*s.Shell.LineEditor {
		t.Errorf("line editor not reported: %v", s.Shell.LineEditor)
	}
	if s.AgentMayType {
		t.Error("agents may type into an open key sequence")
	}
	if st.KeyPending != "Esc" {
		t.Errorf("status key_pending %q", st.KeyPending)
	}
	c := testConn(os.Getpid(), 0)
	c.b = b
	if _, perr := b.agentType(c, "echo hi", true, nil); perr == nil || perr.Code != proto.ErrKeyPending {
		t.Fatalf("agent typed into an open key sequence: %v", perr)
	}
}
