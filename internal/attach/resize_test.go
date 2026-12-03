package attach

import (
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/vt"

	"github.com/openbasalt/cotty/internal/proto"
)

// reflowTerm models the person's terminal on a resize the way VTE (GNOME
// Terminal, Ptyxis), kitty, foot and Konsole behave: on a width change
// every row longer than the new width is rewrapped onto several rows (the
// status row included), the cursor stays with its text, and when the rows
// do not fit the top ones go to the scrollback. Only the text is kept,
// which is all the checks need.
type reflowTerm struct {
	e    *vt.Emulator
	w, h int
}

func newReflowTerm(w, h int) *reflowTerm {
	r := &reflowTerm{w: w, h: h}
	r.e = r.fresh(w, h)
	return r
}

func (r *reflowTerm) fresh(w, h int) *vt.Emulator {
	e := vt.NewEmulator(w, h)
	go func() { _, _ = io.Copy(io.Discard, e) }()
	return e
}

func (r *reflowTerm) write(p []byte) { _, _ = r.e.Write(p) }

// Write lets the client write to the terminal.
func (r *reflowTerm) Write(p []byte) (int, error) { r.write(p); return len(p), nil }

// cellsOf returns row y as one string per column ("" for the second half
// of a wide character), without the blank cells at its end.
func (r *reflowTerm) cellsOf(y int) []string {
	var row []string
	last := -1
	for x := 0; x < r.w; x++ {
		c := r.e.CellAt(x, y)
		s := ""
		if c != nil {
			s = c.Content
		}
		row = append(row, s)
		if s != "" && s != " " {
			last = x
		}
	}
	return row[:last+1]
}

func (r *reflowTerm) resize(w, h int) {
	cur := r.e.CursorPosition()
	var lines [][]string
	curLine, curCol := 0, cur.X
	for y := 0; y < r.h; y++ {
		row := r.cellsOf(y)
		first := len(lines)
		if len(row) == 0 {
			lines = append(lines, nil)
		}
		for len(row) > 0 {
			n := min(w, len(row))
			lines = append(lines, row[:n])
			row = row[n:]
		}
		if y == cur.Y {
			k := min(cur.X/w, len(lines)-1-first)
			curLine, curCol = first+k, cur.X-k*w
		}
	}
	if len(lines) > h {
		drop := min(len(lines)-h, curLine)
		lines = lines[drop:]
		curLine -= drop
		if len(lines) > h {
			lines = lines[:h]
		}
	}
	r.w, r.h = w, h
	r.e = r.fresh(w, h)
	var b strings.Builder
	for y, l := range lines {
		b.WriteString("\x1b[" + strconv.Itoa(y+1) + ";1H")
		for _, s := range l {
			if s == "" {
				continue
			}
			b.WriteString(s)
		}
	}
	b.WriteString("\x1b[" + strconv.Itoa(curLine+1) + ";" + strconv.Itoa(min(curCol, w-1)+1) + "H")
	r.write([]byte(b.String()))
}

func (r *reflowTerm) rows() []string {
	out := make([]string, r.h)
	for y := range out {
		out[y] = strings.TrimRight(strings.Join(r.cellsOf(y), ""), " ")
	}
	return out
}

// resizeClient is an attach client without a broker: what it writes goes
// to a reflowTerm.
func resizeClient(rows, cols int, st proto.Status) (*client, *reflowTerm) {
	a := &client{rows: rows, cols: cols, filter: newFilter(rows - 1), session: "trabalho", status: st,
		resizes: make(chan [2]int, 1)}
	a.emu = newLocalEmu(cols, rows-1)
	term := newReflowTerm(cols, rows)
	a.term = term
	term.write(a.filter.margins())
	return a, term
}

// feedSession feeds program output through the client to the terminal.
func feedSession(a *client, term *reflowTerm, p string) {
	a.emu.write([]byte(p))
	out := a.filter.Write([]byte(p))
	if a.filter.takeTouched() || a.repaint {
		a.repaint = false
		out = append(out, a.repaintBytes()...)
	}
	term.write(out)
	term.write(a.statusBytes())
}

// checkOneStatus fails unless the last row is the status line and no
// other row holds a piece of it.
func checkOneStatus(t *testing.T, step string, term *reflowTerm) {
	t.Helper()
	rows := term.rows()
	last := rows[len(rows)-1]
	if !strings.HasPrefix(last, " cotty:trabalho ") {
		t.Errorf("%s: last row is not the status line: %q\n%s", step, last, strings.Join(rows, "\n"))
	}
	for y, r := range rows[:len(rows)-1] {
		for _, piece := range []string{"cotty:", "agents:", "untrusted cotty", "weak"} {
			if strings.Contains(r, piece) {
				t.Errorf("%s: row %d holds a piece of the status line (%q): %q\n%s", step, y, piece, r, strings.Join(rows, "\n"))
			}
		}
	}
}

// TestResizeLeavesOneStatusLine is the owner's case and its neighbours: a
// terminal that rewraps rows on a resize keeps no copy of the old status
// line, the status line never wraps, and the session's rows and cursor
// come back where the program has them.
func TestResizeLeavesOneStatusLine(t *testing.T) {
	st := ownerStatus()
	a, term := resizeClient(50, 204, st)
	feedSession(a, term, "first line\r\nsecond line\r\n$ ")
	checkOneStatus(t, "start", term)
	steps := [][2]int{{60, 158}, {60, 204}, {20, 204}, {70, 204}, {70, 90}, {30, 120}, {31, 119}, {32, 118}, {25, 40}, {50, 204}}
	for _, sz := range steps {
		rows, cols := sz[0], sz[1]
		term.resize(cols, rows)
		a.resize(rows, cols)
		// The latest size is the one queued for the broker.
		select {
		case got := <-a.resizes:
			if got != [2]int{rows - 1, cols} {
				t.Errorf("queued resize %v, want %v", got, [2]int{rows - 1, cols})
			}
		default:
			t.Errorf("no resize queued for %dx%d", cols, rows)
		}
		if !a.repaint {
			t.Errorf("%dx%d: no repaint asked for", cols, rows)
		}
		// What the client writes next: margins, then the repaint (from
		// redraw or with the next output).
		a.redraw(time.Now())
		step := strconv.Itoa(cols) + "x" + strconv.Itoa(rows)
		checkOneStatus(t, step, term)
		got := term.rows()
		text := strings.Join(got, "\n")
		if !strings.Contains(text, "first line") || !strings.Contains(text, "second line") {
			t.Errorf("%s: session rows lost:\n%s", step, text)
		}
		// The cursor is where the program has it: right after the prompt.
		if p := term.e.CursorPosition(); !strings.HasPrefix(got[p.Y], "$") || p.X != 2 {
			t.Errorf("%s: cursor at %d,%d, row %q", step, p.X, p.Y, got[p.Y])
		}
		// The shell answers the new size with more output; still one line.
		feedSession(a, term, "\r\n$ ")
		checkOneStatus(t, step+" after output", term)
	}
}

// TestResizeQueueKeepsLatest: several quick resizes before the broker is
// told leave only the last size queued, and a resize sent while another
// was being sent comes after it (resizeSender sends one at a time).
func TestResizeQueueKeepsLatest(t *testing.T) {
	a, _ := resizeClient(24, 80, proto.Status{})
	for _, sz := range [][2]int{{30, 100}, {20, 70}, {40, 150}} {
		a.resize(sz[0], sz[1])
	}
	if got := <-a.resizes; got != [2]int{39, 150} {
		t.Errorf("queued %v", got)
	}
	select {
	case got := <-a.resizes:
		t.Errorf("a stale size stayed queued: %v", got)
	default:
	}
}

// TestEmuShrinkKeepsCursorRow: when the terminal gets shorter, the copy
// keeps the cursor's row (the rows above it go), as terminals do.
func TestEmuShrinkKeepsCursorRow(t *testing.T) {
	l := newLocalEmu(40, 23)
	var b strings.Builder
	for i := 0; i < 22; i++ {
		b.WriteString("row " + strconv.Itoa(i) + "\r\n")
	}
	b.WriteString("$ ")
	l.write([]byte(b.String()))
	l.resize(40, 9)
	x, y, _ := l.cursor()
	if y != 8 || x != 2 {
		t.Fatalf("cursor %d,%d", x, y)
	}
	if got := stripSGR(l.row(8)); !strings.HasPrefix(got, "$ ") {
		t.Errorf("cursor row %q", got)
	}
	if got := stripSGR(l.row(7)); !strings.HasPrefix(got, "row 21") {
		t.Errorf("row above %q", got)
	}
}

// TestEmuRowIsPlain: a repainted row carries text and SGR only, wide
// characters whole, nothing past the width.
func TestEmuRowIsPlain(t *testing.T) {
	l := newLocalEmu(6, 2)
	l.write([]byte("\x1b]8;;http://x\x07\x1b[31mab\x1b[0m你好"))
	got := l.row(0)
	if strings.Contains(got, "\x1b]") || strings.Contains(got, "\x07") {
		t.Errorf("hyperlink or control in a repaint: %q", got)
	}
	if plain := stripSGR(got); plain != "ab你好" {
		t.Errorf("row %q", plain)
	}
	// A resize that cuts a wide character in two leaves a space.
	l.resize(5, 2)
	if plain := stripSGR(l.row(0)); cells(plain) > 5 || !strings.HasPrefix(plain, "ab你") {
		t.Errorf("row after the cut: %q", plain)
	}
}
