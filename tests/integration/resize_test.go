//go:build vmtest

package integration

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/x/vt"
	"github.com/creack/pty"
)

// The person's terminal on a resize, as VTE (GNOME Terminal, Ptyxis),
// kitty, foot and Konsole behave: rows longer than the new width are
// rewrapped onto several rows, the status row included, before the
// attach client even learns the new size; the cursor stays with its text;
// rows that no longer fit go to the scrollback from the top. Only the
// text is modelled.

// reflowPerson is a person whose terminal rewraps on a resize.
type reflowPerson struct {
	t    *testing.T
	cmd  *exec.Cmd
	pty  *os.File
	mu   sync.Mutex
	e    *vt.Emulator
	w, h int
	raw  bytes.Buffer
	done chan struct{}
}

func newEmu(w, h int) *vt.Emulator {
	e := vt.NewEmulator(w, h)
	// The attach client never forwards a program's queries; anything the
	// emulator would answer is dropped.
	go func() { _, _ = io.Copy(io.Discard, e) }()
	return e
}

func startReflowPerson(t *testing.T, rows, cols int, args ...string) *reflowPerson {
	t.Helper()
	cmd := exec.Command(cottyBin(t), args...)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		t.Fatal(err)
	}
	p := &reflowPerson{t: t, cmd: cmd, pty: f, e: newEmu(cols, rows), w: cols, h: rows, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		buf := make([]byte, 32<<10)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				p.mu.Lock()
				p.raw.Write(buf[:n])
				_, _ = p.e.Write(buf[:n])
				p.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
		_ = f.Close()
		_ = cmd.Wait()
	})
	return p
}

func (p *reflowPerson) typ(s string) {
	p.t.Helper()
	if _, err := p.pty.Write([]byte(s)); err != nil {
		p.t.Fatalf("person typing: %v", err)
	}
}

// cellsOf returns row y, one string per column, without its blank end.
func (p *reflowPerson) cellsOf(y int) []string {
	var row []string
	last := -1
	for x := 0; x < p.w; x++ {
		s := ""
		if c := p.e.CellAt(x, y); c != nil {
			s = c.Content
		}
		row = append(row, s)
		if s != "" && s != " " {
			last = x
		}
	}
	return row[:last+1]
}

func (p *reflowPerson) rows() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, p.h)
	for y := range out {
		out[y] = strings.TrimRight(strings.Join(p.cellsOf(y), ""), " ")
	}
	return out
}

// resize rewraps the screen for the new size, then tells the attach
// client (the kernel's SIGWINCH), in that order, as a terminal does.
func (p *reflowPerson) resize(rows, cols int) {
	p.t.Helper()
	p.mu.Lock()
	cur := p.e.CursorPosition()
	var lines [][]string
	curLine, curCol := 0, cur.X
	for y := 0; y < p.h; y++ {
		row := p.cellsOf(y)
		first := len(lines)
		if len(row) == 0 {
			lines = append(lines, nil)
		}
		for len(row) > 0 {
			n := min(cols, len(row))
			lines = append(lines, row[:n])
			row = row[n:]
		}
		if y == cur.Y {
			k := min(cur.X/cols, len(lines)-1-first)
			curLine, curCol = first+k, cur.X-k*cols
		}
	}
	if len(lines) > rows {
		drop := min(len(lines)-rows, curLine)
		lines = lines[drop:]
		curLine -= drop
		if len(lines) > rows {
			lines = lines[:rows]
		}
	}
	p.w, p.h = cols, rows
	p.e = newEmu(cols, rows)
	var b strings.Builder
	for y, l := range lines {
		b.WriteString("\x1b[" + strconv.Itoa(y+1) + ";1H")
		for _, s := range l {
			b.WriteString(s)
		}
	}
	b.WriteString("\x1b[" + strconv.Itoa(curLine+1) + ";" + strconv.Itoa(min(curCol, cols-1)+1) + "H")
	_, _ = p.e.Write([]byte(b.String()))
	p.mu.Unlock()
	if err := pty.Setsize(p.pty, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}); err != nil {
		p.t.Fatal(err)
	}
	_ = p.cmd.Process.Signal(syscall.SIGWINCH)
}

// statusProblem says what is wrong with the screen's status line, "" when
// there is exactly one, whole, in the last row.
func statusProblem(rows []string, name string) string {
	last := rows[len(rows)-1]
	if !strings.HasPrefix(last, " cotty:"+name) {
		return "the last row is not the status line: " + strconv.Quote(last)
	}
	for y, r := range rows[:len(rows)-1] {
		for _, piece := range []string{"cotty:", "agents:", "not started with", "unconfined agent", "weak "} {
			if strings.Contains(r, piece) {
				return "row " + strconv.Itoa(y) + " holds a piece of a status line (" + strconv.Quote(piece) + "): " + strconv.Quote(r)
			}
		}
	}
	return ""
}

// waitOneStatus waits until the screen has exactly one status line, in
// the last row, and keeps it for a moment.
func (p *reflowPerson) waitOneStatus(step, name string) {
	p.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	good := 0
	why := ""
	for time.Now().Before(deadline) {
		if why = statusProblem(p.rows(), name); why == "" {
			if good++; good == 3 {
				return
			}
		} else {
			good = 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.t.Fatalf("%s: %s\nscreen:\n%s", step, why, strings.Join(p.rows(), "\n"))
}

// waitRow waits until a row of the screen is exactly s.
func (p *reflowPerson) waitRow(step, s string) {
	p.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range p.rows() {
			if r == s {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.t.Fatalf("%s: no row %q:\n%s", step, s, strings.Join(p.rows(), "\n"))
}

// TestResizeOneStatusLine (the owner's report): after every resize,
// narrower, wider, shorter, taller and several quick ones in a row, the
// screen holds exactly one status line, in the last row, not wrapped,
// with no copy of an older one left behind; the session's content comes
// back and the shell keeps working; and the session ends at the
// terminal's last size.
func TestResizeOneStatusLine(t *testing.T) {
	name := "it" + marker("")[:8]
	p := startReflowPerson(t, 30, 110, "new", "--name", name, "--ai", "--", "bash", "--norc", "--noprofile")
	t.Cleanup(func() { killSession(name) })
	// An agent that was not started with cotty agent: the status line
	// carries its alert, as on the owner's screen.
	a := dialAgent(t, name)
	p.waitOneStatus("start", name)
	p.typ("PS1='$ '\r")
	p.typ("echo top-$((6*7))\r")
	p.waitRow("start", "top-42")

	step := 0
	check := func(what string, rows, cols int) {
		t.Helper()
		step++
		label := what + " " + strconv.Itoa(cols) + "x" + strconv.Itoa(rows)
		p.waitOneStatus(label, name)
		// The shell still works, its output lands on the screen.
		out := "step-" + strconv.Itoa(step)
		p.typ("echo step-$((" + strconv.Itoa(step) + "))\r")
		p.waitRow(label, out)
		p.waitOneStatus(label+" after output", name)
		// The session has the terminal's size (one row for the status).
		deadline := time.Now().Add(3 * time.Second)
		for {
			st := a.state()
			if st.Rows == rows-1 && st.Cols == cols {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: session size %dx%d, want %dx%d", label, st.Cols, st.Rows, cols, rows-1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	for _, sz := range []struct {
		what       string
		rows, cols int
	}{
		{"wide", 40, 204}, {"narrow", 45, 158}, {"wide", 45, 204}, {"short", 12, 204}, {"tall", 50, 204},
		{"narrow", 50, 60}, {"wide", 50, 180},
	} {
		p.resize(sz.rows, sz.cols)
		check(sz.what, sz.rows, sz.cols)
	}
	// Several quick changes, as dragging a window corner does.
	quick := [][2]int{{30, 150}, {31, 120}, {45, 80}, {25, 160}, {35, 100}, {36, 99}, {20, 140}}
	for _, sz := range quick {
		p.resize(sz[0], sz[1])
		time.Sleep(15 * time.Millisecond)
	}
	last := quick[len(quick)-1]
	check("after quick changes", last[0], last[1])
	// The first output is still on the screen where it fits.
	if !strings.Contains(strings.Join(p.rows(), "\n"), "step-") {
		t.Errorf("session content lost:\n%s", strings.Join(p.rows(), "\n"))
	}
}
