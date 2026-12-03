//go:build vmtest

package integration

import (
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/openbasalt/cotty/internal/proto"
)

// waitKeyboard polls the agent's state until the keyboard is in the wanted
// state, and returns at once when it is.
func waitKeyboard(t *testing.T, p *person, a *agent, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if a.state().Keyboard == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("keyboard never became %q; person's screen:\n%s", want, strings.Join(p.screen(), "\n"))
}

// resizePerson changes the person's terminal size, as dragging the window
// does (the attach client gets SIGWINCH and resizes the session).
func resizePerson(t *testing.T, p *person, rows, cols uint16) {
	t.Helper()
	if err := pty.Setsize(p.pty, &pty.Winsize{Rows: rows, Cols: cols}); err != nil {
		t.Fatal(err)
	}
	p.emu.Resize(int(cols), int(rows))
	_ = p.cmd.Process.Signal(syscall.SIGWINCH)
}

// TestHoldReleaseImmediateType: the person holds the keyboard, the agent
// is refused and asks for it, the person resizes the window and gives the
// keyboard back, and the agent types a command the moment the state says
// the keyboard is free. The shell must receive the whole command (the
// reported defect: `echo` arrived as `cho`).
func TestHoldReleaseImmediateType(t *testing.T) {
	p, a, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	waitQuiet(t, a)
	for i := 0; i < 5; i++ {
		// ^] k toggles from the status the client last received; a
		// person's next ^] k comes long after that update (a test that
		// pressed it 20 ms after the release toggled back).
		time.Sleep(300 * time.Millisecond)
		p.typ("\x1dk")
		waitKeyboard(t, p, a, proto.KeyboardHeld)
		if err := a.call("type", map[string]any{"text": "echo nope", "enter": true}, nil); proto.ErrorCode(err) != proto.ErrKeyboardHeld {
			t.Fatalf("round %d: agent typed while the keyboard was held: %v", i, err)
		}
		if err := a.call("request_keyboard", nil, nil); err != nil {
			t.Fatal(err)
		}
		p.waitScreen("agent asks for the keyboard", 3*time.Second)
		if i%2 == 1 {
			resizePerson(t, p, uint16(outerRows-i), uint16(outerCols-10*i))
			time.Sleep(200 * time.Millisecond)
		}
		p.typ("\x1dk")
		waitKeyboard(t, p, a, proto.KeyboardFree)
		from := p.mark()
		want := "released-" + string(rune('a'+i))
		if err := a.call("type", map[string]any{"text": "echo " + want + "-$((40+2))", "enter": true}, nil); err != nil {
			t.Fatalf("round %d: agent refused right after the release: %v", i, err)
		}
		p.waitOutput(from, want+"-42", 5*time.Second)
		if out := p.output()[from:]; strings.Contains(out, "command not found") {
			t.Fatalf("round %d: the command arrived damaged:\n%s", i, out)
		}
	}
	resizePerson(t, p, outerRows, outerCols)
}

// TestPendingKeyNotEaten: the person leaves the shell's line editor in the
// middle of a key sequence: a lone Esc (Meta prefix), or Ctrl-] twice
// (the attach client sends one literal Ctrl-], readline's
// character-search, which waits for the character to search for). Long
// after (no person_typing), the agent types a command. Before the fix its
// first character was taken by the open sequence (`cho: command not
// found`); now the agent is refused with key_pending and nothing reaches
// the shell, and once the person finishes the key the command arrives
// whole.
func TestPendingKeyNotEaten(t *testing.T) {
	for name, key := range map[string]string{"esc": "\x1b", "literal ctrl-]": "\x1d\x1d", "numeric argument": "\x1b3"} {
		t.Run(name, func(t *testing.T) {
			p, a, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
			p.typ("PS1='$ '\r")
			waitQuiet(t, a)
			p.typ(key)
			time.Sleep(1700 * time.Millisecond) // past person_typing
			from := p.mark()
			err := a.call("type", map[string]any{"text": "echo pk-$((1+1))", "enter": true}, nil)
			if proto.ErrorCode(err) != proto.ErrKeyPending {
				time.Sleep(time.Second)
				t.Fatalf("agent typed into an open key sequence (%v); the shell showed:\n%s", err, p.output()[from:])
			}
			p.waitScreen(" pending (^C) ", 3*time.Second)
			// The person finishes it: C-c abandons the sequence and the line.
			p.typ("\x03")
			waitQuiet(t, a)
			from = p.mark()
			if err := a.call("type", map[string]any{"text": "echo pk-$((1+1))", "enter": true}, nil); err != nil {
				t.Fatalf("agent refused after the person finished the key: %v", err)
			}
			p.waitOutput(from, "pk-2", 5*time.Second)
			if out := p.output()[from:]; strings.Contains(out, "command not found") {
				t.Fatalf("the command arrived damaged:\n%s", out)
			}
		})
	}
}

// TestStatusNamesTypingAgent: with two agents attached, the person's
// status line says which one typed.
func TestStatusNamesTypingAgent(t *testing.T) {
	p, a1, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	a2 := dialAgent(t, name)
	waitQuiet(t, a1)
	if err := a2.call("type", map[string]any{"text": "echo second-agent"}, nil); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`agent [A-Za-z0-9._-]+ [0-9]+> echo`)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if re.MatchString(p.statusLine()) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("status line does not name the agent: %q", p.statusLine())
}

// TestAgentInOwnSession: a program in the session that connects to the
// session as an agent (an unconfined agent reading the terminal it runs
// in) is refused with agent_host, and while it runs no other agent
// reaches the session either.
func TestAgentInOwnSession(t *testing.T) {
	p, a, name := newSession(t, nil, "bash", "--norc", "--noprofile")
	p.typ("PS1='$ '\r")
	waitQuiet(t, a)
	bin := cottyBin(t)
	out := marker("/tmp/cotty-host-")
	// cotty mcp in the session, as an unconfined agent CLI would run it:
	// a term_read of this session through it must fail.
	script := `{ printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"1"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"term_read","arguments":{"session":"` + name + `"}}}'; sleep 4; } | ` + bin + ` mcp > ` + out + ` 2>/dev/null`
	p.typ(script + "\r")
	// While it runs, the outside agent's connection is closed and a new
	// one is refused.
	deadline := time.Now().Add(5 * time.Second)
	refused := false
	for time.Now().Before(deadline) && !refused {
		err := a.call("state", nil, nil)
		refused = err != nil
		time.Sleep(50 * time.Millisecond)
	}
	if !refused {
		t.Fatal("an agent outside kept reading the session while cotty mcp ran in it")
	}
	cl, err := proto.Dial(socketPath(name))
	if err == nil {
		_, herr := cl.Hello(t.Context(), proto.Hello{Role: proto.RoleAgent, Client: "it"})
		_ = cl.Close()
		if proto.ErrorCode(herr) != proto.ErrAgentHost {
			t.Errorf("new agent while the session hosts one: %v", herr)
		}
	}
	time.Sleep(6 * time.Second)
	b, _ := os.ReadFile(out)
	_ = os.Remove(out)
	if !strings.Contains(string(b), "isError") || strings.Contains(string(b), "PS1") {
		t.Errorf("cotty mcp in the session read it: %s", b)
	}
	// It ended: the session is reachable again, and what was on screen
	// while it ran reads [private].
	waitQuiet(t, dialAgent(t, name))
}
