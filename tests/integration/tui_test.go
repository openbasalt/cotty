//go:build vmtest

package integration

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/x/vt"
	"github.com/creack/pty"

	"github.com/openbasalt/cotty/internal/proto"
)

// tuiTerm is a terminal of a given size running the session manager, as
// a terminal emulator (or a phone's) would.
type tuiTerm struct {
	t          *testing.T
	cmd        *exec.Cmd
	pty        *os.File
	mu         sync.Mutex
	emu        *vt.SafeEmulator
	cols, rows int
	done       chan struct{}
}

func startTUI(t *testing.T, cols, rows int, args ...string) *tuiTerm {
	t.Helper()
	cmd := exec.Command(cottyBin(t), args...)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "NO_COLOR=1")
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		t.Fatal(err)
	}
	tt := &tuiTerm{t: t, cmd: cmd, pty: f, emu: vt.NewSafeEmulator(cols, rows), cols: cols, rows: rows, done: make(chan struct{})}
	go func() { _, _ = io.Copy(f, tt.emu) }()
	go func() {
		defer close(tt.done)
		buf := make([]byte, 32<<10)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				tt.mu.Lock()
				_, _ = tt.emu.Write(buf[:n])
				tt.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-tt.done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
		_ = f.Close()
		_ = cmd.Wait()
	})
	return tt
}

func (tt *tuiTerm) typ(s string) {
	tt.t.Helper()
	if _, err := tt.pty.Write([]byte(s)); err != nil {
		tt.t.Fatalf("typing: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
}

func (tt *tuiTerm) screen() []string {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	out := make([]string, tt.rows)
	for y := 0; y < tt.rows; y++ {
		var b strings.Builder
		for x := 0; x < tt.cols; {
			c := tt.emu.CellAt(x, y)
			if c == nil || c.Content == "" {
				b.WriteByte(' ')
				x++
				continue
			}
			b.WriteString(c.Content)
			x += max(c.Width, 1)
		}
		out[y] = strings.TrimRight(b.String(), " ")
	}
	return out
}

func (tt *tuiTerm) text() string { return strings.Join(tt.screen(), "\n") }

func (tt *tuiTerm) wait(s string, d time.Duration) {
	tt.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(tt.text(), s) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	tt.t.Fatalf("the screen never showed %q:\n%s", s, tt.text())
}

func (tt *tuiTerm) waitGone(s string, d time.Duration) {
	tt.t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !strings.Contains(tt.text(), s) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	tt.t.Fatalf("the screen still shows %q:\n%s", s, tt.text())
}

// resize changes the terminal's size, as a window or a phone rotation
// does (the kernel sends SIGWINCH).
func (tt *tuiTerm) resize(cols, rows int) {
	tt.mu.Lock()
	tt.cols, tt.rows = cols, rows
	tt.emu.Resize(cols, rows)
	tt.mu.Unlock()
	if err := pty.Setsize(tt.pty, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}); err != nil {
		tt.t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
}

// dump logs the screen and keeps it for the report when
// COTTY_TUI_DUMPS names a directory.
func (tt *tuiTerm) dump(label string) {
	tt.t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s (%dx%d)\n", label, tt.cols, tt.rows)
	for _, l := range tt.screen() {
		b.WriteString(l + "|\n")
	}
	tt.t.Log("\n" + b.String())
	if d := os.Getenv("COTTY_TUI_DUMPS"); d != "" {
		f, err := os.OpenFile(filepath.Join(d, "screens.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(b.String() + "\n")
			_ = f.Close()
		}
	}
	for i, l := range tt.screen() {
		if w := len([]rune(l)); w > tt.cols {
			tt.t.Errorf("%s: line %d wider than the terminal (%d > %d)", label, i, w, tt.cols)
		}
	}
}

// selectRow moves the selection to the named session.
func (tt *tuiTerm) selectRow(name string) {
	tt.t.Helper()
	tt.typ("k k k k k k k k k k")
	for i := 0; i < 20; i++ {
		for _, l := range tt.screen() {
			if rest, ok := strings.CutPrefix(l, "> "); ok {
				rest = strings.TrimPrefix(strings.TrimPrefix(rest, "! "), "  ")
				if strings.HasPrefix(rest, name+" ") || rest == name {
					return
				}
			}
		}
		tt.typ("j")
	}
	tt.t.Fatalf("could not select %s:\n%s", name, tt.text())
}

var codeRE = regexp.MustCompile(`[0-9A-Z]{5}-[0-9A-Z]{5}`)

// detachedSession starts a session with cotty new -d and returns its
// reattach code.
func detachedSession(t *testing.T, name string, extra ...string) string {
	t.Helper()
	args := append([]string{"new", "-d", "--name", name}, extra...)
	args = append(args, "--", "bash", "--norc", "--noprofile")
	p := startPerson(t, args...)
	p.waitOutput(0, "reattach code", 10*time.Second)
	p.waitExit(5 * time.Second)
	t.Cleanup(func() { killSession(name) })
	code := codeRE.FindString(p.output())
	if code == "" {
		t.Fatalf("no code: %s", p.output())
	}
	return code
}

// TestTUIScreensAndAttention: the list at 158, 69 and 40 columns, with a
// lit secret prompt and an agent asking for the keyboard marked and
// listed first; a resize while open; a session ending while listed.
func TestTUIScreensAndAttention(t *testing.T) {
	id := marker("")[:6]
	quiet, lock, kbd := "tq"+id, "tl"+id, "tk"+id
	detachedSession(t, quiet)
	// The secret prompt: a person attached types read -rs.
	p := startPerson(t, "new", "--name", lock, "--ai", "--policy", "confirm", "--", "bash", "--norc", "--noprofile")
	p.waitScreen("cotty:"+lock, 10*time.Second)
	t.Cleanup(func() { killSession(lock) })
	p.typ("PS1='$ '; read -rs X\r")
	p.waitScreen("LOCK", 5*time.Second)
	// An agent asks for the keyboard.
	detachedSession(t, kbd, "--ai")
	a := dialAgent(t, kbd)
	if err := a.call("request_keyboard", nil, nil); err != nil {
		t.Fatal(err)
	}

	tt := startTUI(t, 158, 30)
	tt.wait("need you", 10*time.Second)
	tt.wait("LOCK bash", 5*time.Second)
	tt.wait("wants keyboard", 5*time.Second)
	tt.dump("158 columns")
	scr := tt.screen()
	first, second := "", ""
	for _, l := range scr {
		if strings.Contains(l, lock) || strings.Contains(l, kbd) || strings.Contains(l, quiet) {
			switch {
			case first == "":
				first = l
			case second == "":
				second = l
			}
		}
	}
	if !strings.Contains(first, "! "+lock) || !strings.Contains(second, "! "+kbd) {
		t.Errorf("the sessions that need the person are not first and marked:\n%s", tt.text())
	}
	tt.resize(69, 24)
	tt.wait("ASSUR", 5*time.Second)
	tt.dump("69 columns (resized while open)")
	tt.resize(40, 24)
	tt.waitGone("ASSUR", 5*time.Second)
	tt.wait("! LOCK bash", 5*time.Second)
	tt.dump("40 columns (resized while open)")
	tt.typ("?")
	tt.wait("Keys (plain letters", 3*time.Second)
	tt.dump("40 columns, help")
	tt.typ("x")

	// The secret prompt ends: the mark goes.
	p.typ("x\r")
	tt.waitGone("LOCK bash", 5*time.Second)
	// A session ends while listed.
	killSession(quiet)
	tt.waitGone(quiet, 10*time.Second)
	tt.dump("40 columns, after a session ended")
	tt.typ("q")
	select {
	case <-tt.done:
	case <-time.After(5 * time.Second):
		t.Fatal("q did not quit")
	}
}

// TestTUIAttachDetach: attach from the list (cotty attach asks for the
// reattach code), detach back to the list with the new code shown, share
// and hide with the code, where to find the code, and the agent command.
func TestTUIAttachDetach(t *testing.T) {
	name := "ta" + marker("")[:6]
	code := detachedSession(t, name)
	tt := startTUI(t, 69, 24)
	tt.wait(name, 10*time.Second)
	tt.selectRow(name)
	tt.typ("a")
	tt.wait("Reattach code", 5*time.Second)
	tt.typ(code + "\r")
	tt.wait("cotty:"+name, 10*time.Second)
	tt.typ("PS1='$ '; echo inside-$((40+2))\r")
	tt.wait("inside-42", 5*time.Second)
	tt.dump("69 columns, attached from the manager")
	tt.typ("\x1dd")
	tt.wait("[detached from cotty session "+name+"; reattach code", 10*time.Second)
	tt.wait("[any key: back to the session manager]", 5*time.Second)
	tt.dump("69 columns, detached, before the list comes back")
	newCode := ""
	for _, c := range codeRE.FindAllString(tt.text(), -1) {
		if c != code {
			newCode = c
		}
	}
	if newCode == "" {
		t.Fatalf("no new code after the detach:\n%s", tt.text())
	}
	tt.typ("x")
	tt.wait("cotty sessions", 5*time.Second)
	tt.dump("69 columns, back in the list after detach")
	tt.typ("c")
	tt.wait("shown when you detach", 3*time.Second)
	// Share and hide: cotty share asks for the code.
	tt.typ("s")
	tt.wait("Reattach code", 5*time.Second)
	tt.typ(newCode + "\r")
	tt.wait("session "+name+" is shared with agents", 10*time.Second)
	// The list follows the broker's info event.
	tt.wait("shared with agents, policy", 5*time.Second)
	tt.typ("s")
	tt.wait("Reattach code", 5*time.Second)
	tt.typ(newCode + "\r")
	tt.wait("session "+name+" is hidden from agents", 10*time.Second)
	tt.typ("g")
	tt.wait("cotty agent --session "+name+" -- ", 3*time.Second)
	tt.dump("69 columns, agent command")
}

// TestTUINewEndShare: a new session from the form (detached, shared,
// confirm policy) with its code shown; sharing another session; ending
// the new one (nobody attached: no code).
func TestTUINewEndShare(t *testing.T) {
	name := "tn" + marker("")[:6]
	other := "to" + marker("")[:6]
	otherCode := detachedSession(t, other)
	tt := startTUI(t, 40, 24)
	tt.wait("cotty sessions", 10*time.Second)
	tt.typ("n")
	tt.wait("New session", 3*time.Second)
	tt.typ(name + "\r")
	tt.wait("shared with agents: no", 3*time.Second)
	tt.typ("a")
	tt.typ("p")
	tt.typ("d")
	tt.dump("40 columns, new session form")
	tt.typ("y")
	t.Cleanup(func() { killSession(name) })
	tt.wait("session "+name+" started", 15*time.Second)
	tt.wait("[any key: back to the session manager]", 5*time.Second)
	tt.dump("40 columns, new session started")
	tt.typ("x")
	tt.wait("cotty sessions", 5*time.Second)
	tt.wait(name, 5*time.Second)
	var info struct {
		Shared bool   `json:"shared"`
		Policy string `json:"policy"`
	}
	cl := dialInfo(t, name)
	if err := cl.Call(context.Background(), "info", nil, &info); err != nil || !info.Shared || info.Policy != "confirm" {
		t.Fatalf("the new session: %+v %v", info, err)
	}
	// Share another session: cotty share asks for its code, echo off.
	tt.selectRow(other)
	tt.typ("s")
	tt.wait("Reattach code", 5*time.Second)
	tt.typ(otherCode)
	if strings.Contains(tt.text(), otherCode) {
		t.Errorf("the code shows while typed:\n%s", tt.text())
	}
	tt.dump("40 columns, code prompt of cotty share")
	tt.typ("\r")
	tt.wait("is shared with agents", 10*time.Second)
	// End the new session: nobody attached, no code.
	tt.selectRow(name)
	tt.typ("e")
	tt.wait("End session "+name+"?", 3*time.Second)
	tt.typ("y")
	tt.wait("session "+name+" ended", 10*time.Second)
	tt.waitGone("> ! "+name, 5*time.Second)
	tt.dump("40 columns, after ending a session")
}

// dialInfo opens an info connection to a shared session (this test is not
// the cotty binary, so the broker answers it as an agent).
func dialInfo(t *testing.T, name string) *proto.Client {
	t.Helper()
	cl, err := proto.Dial(socketPath(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	if _, err := cl.Hello(context.Background(), proto.Hello{Role: proto.RoleInfo, Client: "cotty-it"}); err != nil {
		t.Fatal(err)
	}
	return cl
}
