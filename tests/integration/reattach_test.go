//go:build vmtest

package integration

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// The reattach code overlay (^] c), the attach request prompt of the
// attached client, and what agents see of both (nothing). Run in the lab
// VM (tests/lab/vm-broker.sh test).

// dumpScreen logs a person's screen (and appends it to
// $COTTY_TUI_DUMPS/screens.txt), for the docs and the PR.
func dumpScreen(t *testing.T, label string, rows []string) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s\n", label)
	for _, l := range rows {
		b.WriteString(l + "|\n")
	}
	t.Log("\n" + b.String())
	if d := os.Getenv("COTTY_TUI_DUMPS"); d != "" {
		if f, err := os.OpenFile(filepath.Join(d, "screens.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(b.String() + "\n")
			_ = f.Close()
		}
	}
}

// sessionRows is the person's screen without the status line.
func (p *person) sessionRows() string { return strings.Join(p.screen()[:outerRows-1], "\n") }

// waitGone waits until the person's screen no longer shows s.
func (p *person) waitGone(s string, d time.Duration) {
	p.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !strings.Contains(strings.Join(p.screen(), "\n"), s) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.t.Fatalf("person's screen still shows %q:\n%s", s, strings.Join(p.screen(), "\n"))
}

// dropAgent closes the test's agent connection. The test process is the
// agent, and every terminal it starts runs below it: while the agent is
// connected, the broker does not ask the attached person about an attach
// from those terminals (TestAttachUnderAgentNotAsked), as it would not
// for an agent CLI's tool call. Requests from another terminal of the
// person's are tested with the agent gone, and a new agent connection
// made afterwards checks what agents see.
func dropAgent(a *agent) {
	_ = a.cl.Close()
	time.Sleep(300 * time.Millisecond)
}

var overlayCodeRE = regexp.MustCompile(`\b([0-9A-Z]{5}-[0-9A-Z]{5})\b`)

// showCode opens the code overlay and returns the code it shows.
func showCode(t *testing.T, p *person) string {
	t.Helper()
	p.typ("\x1dc")
	p.waitScreen("reattach code, session", 5*time.Second)
	m := overlayCodeRE.FindStringSubmatch(p.sessionRows())
	if m == nil {
		t.Fatalf("no code in the overlay:\n%s", strings.Join(p.screen(), "\n"))
	}
	return m[1]
}

// TestCodeOverlay: ^] c shows the code in a box that stays (it is
// readable and selectable), is drawn again over output and after a
// resize, copies it with y through OSC 52 written to the person's own
// terminal, and goes on any other key with the screen restored. Keys
// typed meanwhile never reach the session; the agent never sees the
// code, the copy or the box.
func TestCodeOverlay(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '; echo before-$((6*7))\r")
	p.waitScreen("before-42", 5*time.Second)
	code := showCode(t, p)
	dumpScreen(t, "^] c: the code overlay", p.screen())
	if strings.Contains(p.statusLine(), code) {
		t.Errorf("the code is on the status line: %q", p.statusLine())
	}
	// It stays: no timer of a few seconds takes it away.
	time.Sleep(4 * time.Second)
	if !strings.Contains(p.sessionRows(), code) || !strings.Contains(p.sessionRows(), "closes in") {
		t.Fatalf("the overlay went away or has no countdown:\n%s", strings.Join(p.screen(), "\n"))
	}
	// Output from the session does not take it away for good.
	_ = a.call("type", map[string]any{"text": "for i in 1 2 3 4 5; do echo out-$i; done", "enter": true}, nil)
	a.waitScreen("out-5", 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	if !strings.Contains(p.sessionRows(), code) {
		t.Fatalf("output erased the overlay:\n%s", strings.Join(p.screen(), "\n"))
	}
	// A resize draws it again at the new size.
	from := p.mark()
	if err := pty.Setsize(p.pty, &pty.Winsize{Rows: 20, Cols: 70}); err != nil {
		t.Fatal(err)
	}
	p.waitOutput(from, code, 5*time.Second)
	from = p.mark()
	if err := pty.Setsize(p.pty, &pty.Winsize{Rows: outerRows, Cols: outerCols}); err != nil {
		t.Fatal(err)
	}
	p.waitOutput(from, code, 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	// y copies: OSC 52 to the person's terminal, the box stays.
	from = p.mark()
	p.typ("y")
	p.waitOutput(from, "\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(code))+"\x07", 5*time.Second)
	p.waitScreen("Sent with OSC 52", 5*time.Second)
	dumpScreen(t, "^] c, then y: copied", p.screen())
	// Keys typed while it is shown never reach the session: this read
	// closes it and is swallowed.
	p.typ("echo leaked-$((2+2))\r")
	p.waitGone("reattach code, session", 5*time.Second)
	time.Sleep(500 * time.Millisecond)
	if strings.Contains(a.screenText(), "leaked-4") || strings.Contains(p.sessionRows(), "leaked-4") {
		t.Fatalf("keys typed at the overlay reached the session:\n%s", a.screenText())
	}
	// The screen is the session's again.
	if !strings.Contains(p.sessionRows(), "before-42") || !strings.Contains(p.sessionRows(), "out-5") {
		t.Fatalf("screen not restored:\n%s", strings.Join(p.screen(), "\n"))
	}
	dumpScreen(t, "after a key: the session again", p.screen())
	// The session is usable.
	from = p.mark()
	p.typ("echo after-$((7*6))\r")
	p.waitOutput(from, "after-42", 5*time.Second)
	// Nothing of it reached the agent, the audit log or the broker logs.
	assertNoLeak(t, a, code, base64.StdEncoding.EncodeToString([]byte(code)))
	if s := a.all(); strings.Contains(s, "reattach code") {
		t.Errorf("the agent saw the overlay")
	}
	_ = name
}

// TestCodeOverlayTimeout: without a key the overlay closes after 60 s.
func TestCodeOverlayTimeout(t *testing.T) {
	p, _, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	code := showCode(t, p)
	time.Sleep(50 * time.Second)
	if !strings.Contains(p.sessionRows(), code) {
		t.Fatalf("closed before 60 s:\n%s", strings.Join(p.screen(), "\n"))
	}
	p.waitGone(code, 15*time.Second)
}

// TestAgentHotkeyNoOverlay: a ^] c typed by an agent goes to the session,
// never to the person's client: no overlay, no code anywhere.
func TestAgentHotkeyNoOverlay(t *testing.T) {
	p, a, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	waitQuiet(t, a)
	_ = a.call("type", map[string]any{"text": "\x1dc"}, nil)
	_ = a.call("type", map[string]any{"text": "\x1dc", "enter": true}, nil)
	time.Sleep(1500 * time.Millisecond)
	if strings.Contains(strings.Join(p.screen(), "\n"), "reattach code") {
		t.Fatalf("an agent's ^] c opened the overlay:\n%s", strings.Join(p.screen(), "\n"))
	}
	if overlayCodeRE.MatchString(a.all()) {
		t.Fatalf("a code-like string reached the agent: %q", overlayCodeRE.FindString(a.all()))
	}
}

// attachRequestPty returns the terminal name the requester's prompt
// says the request names ("it names this terminal, pts/N").
var namesTermRE = regexp.MustCompile(`it names this terminal, (pts/[0-9]+)`)

// TestReattachAllow: an attach from another terminal of the person's
// opens a prompt in the attached client at once, naming that terminal;
// y allows it and copies the code to the clipboard (OSC 52, the
// person's terminal only); the new terminal is told and gets in with the
// code. The agent learns nothing but the people count.
func TestReattachAllow(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	q := startPerson(t, "attach", name)
	q.waitOutput(0, "now asks whether to let this one in", 10*time.Second)
	q.waitOutput(0, "Reattach code", 5*time.Second)
	p.waitScreen("wants to attach", 5*time.Second)
	dumpScreen(t, "attached terminal: the request", p.screen())
	a = dialAgent(t, name)
	if m := namesTermRE.FindStringSubmatch(q.output()); m == nil || !strings.Contains(p.sessionRows(), m[1]) {
		t.Errorf("the request does not name the requester's terminal (%v):\n%s", m, p.sessionRows())
	}
	if strings.Contains(a.all(), "wants to attach") || a.state().Persons != 1 {
		t.Errorf("the agent sees the request: persons %d", a.state().Persons)
	}
	time.Sleep(900 * time.Millisecond)
	from := p.mark()
	p.typ("y")
	p.waitScreen("Allowed.", 5*time.Second)
	dumpScreen(t, "attached terminal: allowed, the code to paste", p.screen())
	m := overlayCodeRE.FindStringSubmatch(p.sessionRows())
	if m == nil {
		t.Fatalf("no code shown after y:\n%s", p.sessionRows())
	}
	code := m[1]
	p.waitOutput(from, "\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(code))+"\x07", 5*time.Second)
	q.waitOutput(0, "allowed in the attached terminal", 5*time.Second)
	q.typ(code + "\r")
	q.waitScreen("cotty:"+name, 10*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for a.state().Persons != 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := a.state().Persons; n != 2 {
		t.Fatalf("persons %d after the allowed attach", n)
	}
	p.typ("x")
	p.waitGone("Allowed.", 5*time.Second)
	from = q.mark()
	q.typ("echo second-$((3*3))\r")
	q.waitOutput(from, "second-9", 5*time.Second)
	assertNoLeak(t, a, code, base64.StdEncoding.EncodeToString([]byte(code)))
}

// TestReattachRefuse: n (or Esc) refuses: the requester is told and ends;
// its terminal is not asked about again for a while.
func TestReattachRefuse(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	q := startPerson(t, "attach", name)
	p.waitScreen("wants to attach", 10*time.Second)
	// Typed at once (a person typing in the session): ignored.
	p.typ("n")
	time.Sleep(200 * time.Millisecond)
	if !strings.Contains(p.sessionRows(), "wants to attach") {
		t.Fatal("a key typed as the request appeared answered it")
	}
	time.Sleep(900 * time.Millisecond)
	p.typ("\x1b")
	q.waitOutput(0, "refused in the attached terminal", 10*time.Second)
	q.waitExit(5 * time.Second)
	p.waitGone("wants to attach", 5*time.Second)
	a = dialAgent(t, name)
	if n := a.state().Persons; n != 1 {
		t.Fatalf("persons %d", n)
	}
	// The session is the person's as before, with nothing typed into it.
	from := p.mark()
	p.typ("echo still-$((1+1))\r")
	p.waitOutput(from, "still-2", 5*time.Second)
	if strings.Contains(a.screenText(), "$ n") {
		t.Errorf("the ignored key reached the session:\n%s", a.screenText())
	}
}

// TestReattachCancel: Esc at the new terminal's code prompt cancels (exit
// status 3), and the attached client's prompt goes away.
func TestReattachCancel(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	q := startPerson(t, "attach", name)
	q.waitOutput(0, "Esc cancels", 10*time.Second)
	p.waitScreen("wants to attach", 5*time.Second)
	q.typ("ab")
	q.typ("\x7f\x7f")
	time.Sleep(200 * time.Millisecond)
	q.typ("\x7f") // Backspace on the empty field
	q.waitOutput(0, "cancelled", 5*time.Second)
	q.waitExit(5 * time.Second)
	_ = q.cmd.Wait()
	if st := q.cmd.ProcessState; st == nil || st.ExitCode() != 3 {
		t.Errorf("exit status %v, want 3", st)
	}
	p.waitGone("wants to attach", 5*time.Second)
	r := startPerson(t, "attach", name)
	r.waitOutput(0, "Esc cancels", 10*time.Second)
	time.Sleep(300 * time.Millisecond)
	r.typ("\x1b")
	r.waitOutput(0, "cancelled", 5*time.Second)
	r.waitExit(5 * time.Second)
}

// TestReattachCodeThenAllow: a person who types the code without
// answering first: the request turns into one that already proved the
// code, and y lets the terminal in.
func TestReattachCodeThenAllow(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	code := showCode(t, p)
	p.typ("x")
	p.waitGone("reattach code, session", 5*time.Second)
	q := startPerson(t, "attach", name)
	q.waitOutput(0, "Reattach code", 10*time.Second)
	p.waitScreen("wants to attach", 5*time.Second)
	q.typ(code + "\r")
	p.waitScreen("already entered the code", 5*time.Second)
	dumpScreen(t, "attached terminal: a request with the code", p.screen())
	time.Sleep(900 * time.Millisecond)
	p.typ("y")
	q.waitScreen("cotty:"+name, 10*time.Second)
}

// TestReattachRequestTimeout: nobody answers: after 60 s the prompt goes
// in the attached client; the new terminal can still enter the code,
// which is then asked about again.
func TestReattachRequestTimeout(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	code := showCode(t, p)
	p.typ("x")
	p.waitGone("reattach code, session", 5*time.Second)
	q := startPerson(t, "attach", name)
	q.waitOutput(0, "Reattach code", 10*time.Second)
	p.waitScreen("wants to attach", 5*time.Second)
	time.Sleep(55 * time.Second)
	if !strings.Contains(p.sessionRows(), "wants to attach") {
		t.Fatal("the request went before its time")
	}
	p.waitGone("wants to attach", 15*time.Second)
	q.typ(code + "\r")
	p.waitScreen("already entered the code", 5*time.Second)
	time.Sleep(900 * time.Millisecond)
	p.typ("y")
	q.waitScreen("cotty:"+name, 10*time.Second)
}

// TestAgentCannotAnswerRequest: what an agent types while a request is
// shown goes to the session, never to the prompt.
func TestAgentCannotAnswerRequest(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	q := startPerson(t, "attach", name)
	p.waitScreen("wants to attach", 10*time.Second)
	a = dialAgent(t, name)
	waitQuiet(t, a)
	if strings.Contains(a.all(), "wants to attach") {
		t.Error("the agent sees the request")
	}
	time.Sleep(900 * time.Millisecond)
	_ = a.call("type", map[string]any{"text": "y"}, nil)
	_ = a.call("type", map[string]any{"text": "y", "enter": true}, nil)
	time.Sleep(1500 * time.Millisecond)
	if !strings.Contains(p.sessionRows(), "wants to attach") {
		t.Fatalf("an agent's keys answered the request:\n%s", strings.Join(p.screen(), "\n"))
	}
	if strings.Contains(q.output(), "allowed in the attached terminal") {
		t.Fatal("the requester was told it was allowed")
	}
	p.typ("n")
	q.waitOutput(0, "refused", 10*time.Second)
}

// TestTUIAttachAsksAttached: from the session manager, a on a session
// with a person attached says where the code comes from; Esc goes back
// to the list without a pause.
func TestTUIAttachAsksAttached(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	dropAgent(a)
	tt := startTUI(t, 100, 30)
	tt.wait(name, 10*time.Second)
	tt.selectRow(name)
	tt.typ("a")
	tt.wait("which a person is attached to", 5*time.Second)
	tt.wait("Esc cancels", 5*time.Second)
	p.waitScreen("wants to attach", 5*time.Second)
	tt.dump("100 columns, attach to a session with a person attached")
	tt.typ("\x1b")
	tt.wait("cotty sessions", 5*time.Second)
	p.waitGone("wants to attach", 5*time.Second)
}

// TestAttachUnderAgentNotAsked: an attach started below a process that
// is connected to the session as an agent (an agent CLI's tool call
// running cotty attach in a pty it made) raises no request: the attached
// person is not asked, and the code is needed as before.
func TestAttachUnderAgentNotAsked(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	_ = a.state() // connected
	q := startPerson(t, "attach", name)
	q.waitOutput(0, "Reattach code", 10*time.Second)
	time.Sleep(1500 * time.Millisecond)
	if strings.Contains(q.output(), "now asks whether") || strings.Contains(strings.Join(p.screen(), "\n"), "wants to attach") {
		t.Fatalf("asked the attached person about an attach under an agent:\n%s", strings.Join(p.screen(), "\n"))
	}
	q.typ("\x1b")
	q.waitExit(5 * time.Second)
}
