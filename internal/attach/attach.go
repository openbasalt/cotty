// Package attach is the person's client (`cotty attach`): raw
// passthrough of the session's output to the person's terminal, the
// person's keystrokes to the session, and a status line drawn by cotty in
// the terminal's last row, with hotkeys behind a prefix (Ctrl-]).
package attach

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/vt"
	"golang.org/x/sys/unix"

	"github.com/openbasalt/cotty/internal/harden"
	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// Prefix is the hotkey prefix byte (Ctrl-]).
const Prefix = 0x1d

// Options configures an attach.
type Options struct {
	Session      string
	Socket       string
	CreatorToken string
	// BrokerPID is the broker's pid when the caller started it (cotty new).
	BrokerPID int
	// Verifier is the guard's broker check (nil: consistency checks only).
	Verifier BrokerVerifier
	// Insecure accepts a -dev-insecure broker (admission without secret).
	Insecure bool
	// CodeOnly never asks the attached person to approve without the
	// reattach code (cotty attach --code).
	CodeOnly bool
	In       *os.File // the person's terminal input (stdin)
	Out      *os.File // the person's terminal output (stdout)
	Client   string
}

// Result tells how an attach ended.
type Result struct {
	Detached bool
	Code     string // reattach code, after a detach
	Ended    bool
	ExitCode int
}

// Run attaches until detach or session end.
func Run(opts Options) (Result, error) {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Client == "" {
		opts.Client = "cotty-attach"
	}
	rows, cols, err := termSize(opts.Out)
	if err != nil {
		return Result{}, fmt.Errorf("the person's terminal: %w", err)
	}
	if rows < 3 || cols < 10 {
		return Result{}, errors.New("terminal too small")
	}
	cl, hello, err := connect(opts, rows-1, cols)
	if err != nil {
		return Result{}, err
	}
	defer cl.Close()
	// From here on this process holds unmasked output and the person's
	// keystrokes: no core dumps, no ptrace by other processes of the user
	// (Connect already did this before the reattach code was typed).
	if err := harden.Process(); err != nil {
		return Result{}, fmt.Errorf("hardening: %w", err)
	}
	restore, err := makeRaw(opts.In)
	if err != nil {
		return Result{}, err
	}
	a := &client{opts: opts, cl: cl, rows: rows, cols: cols, filter: newFilter(rows - 1),
		session: hello.Session, msgs: make(chan string, 8), term: opts.Out,
		codes: make(chan fetchedCode, 4), clip: detectClipboard(os.Getenv)}
	a.emu = newLocalEmu(cols, rows-1)
	a.status.Shared, a.status.Assurance = hello.Shared, hello.Assurance
	// The terminal is restored on every way out, a panic included (the
	// panic goes on after the restore).
	defer func() {
		r := recover()
		a.cleanup()
		restore()
		if r != nil {
			panic(r)
		}
	}()
	return a.loop()
}

func connect(opts Options, rows, cols int) (*proto.Client, proto.HelloResult, error) {
	return Connect(ConnectOptions{Socket: opts.Socket, Session: opts.Session,
		Hello: proto.Hello{Role: proto.RolePerson, Client: opts.Client, Rows: rows, Cols: cols,
			Features: []string{proto.FeatureAttachPrompt}},
		CreatorToken: opts.CreatorToken, BrokerPID: opts.BrokerPID, Verifier: opts.Verifier,
		PromptCode: PromptCode, Insecure: opts.Insecure, Harden: harden.Process, Approval: !opts.CodeOnly,
		Waiting: func() {
			fmt.Fprintf(os.Stderr, "cotty: code accepted; waiting for the attached person to allow this terminal (y in their terminal, or ^] a)\r\n")
		},
		ApprovalWaiting: func() {
			me := ""
			if name := ownTTY(); name != "" {
				me = " (it names this terminal, " + name + ")"
			}
			fmt.Fprintf(os.Stderr, "cotty: a person is attached to %s; that terminal now asks whether to let this one in%s: press y there "+
				"(n refuses; the reattach code is asked for here if nobody answers)\r\n", opts.Session, me)
		}})
}

// ownTTY names this process's controlling terminal the way the broker
// names a requester's in an attach request ("pts/7"), "" when unknown.
func ownTTY() string {
	st, err := peer.ReadStat(os.Getpid())
	if err != nil || st.TTYNr == 0 {
		return ""
	}
	return peer.TTYName(st.TTYNr)
}

// ErrCodeCancelled is returned by PromptCode when the person cancels the
// code prompt (Esc, or Backspace on the empty field).
var ErrCodeCancelled = errors.New("cancelled")

// ErrAttachRefused is returned by PromptCode when the attached person
// refused this attach (or the broker closed the connection).
var ErrAttachRefused = errors.New("refused in the attached terminal")

// PromptCode reads the reattach code from the controlling terminal with
// echo off (it is never taken from argv or the environment, where other
// processes of the user could read it). The field shows a '*' per
// character; Esc, or Backspace on the empty field, cancels
// (ErrCodeCancelled); Ctrl-U clears it. When the attached person was
// asked (p.Asked), the prompt says so and shows their answer as it comes.
func PromptCode(p CodePrompt) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("no terminal to ask for the reattach code: %w", err)
	}
	defer tty.Close()
	if p.Wrong {
		fmt.Fprint(tty, "cotty: wrong code (a session cannot be reattached without its code; if it is lost, `cotty kill NAME` "+
			"ends the session while nobody is attached to it)\r\n")
	}
	if p.Asked && !p.Wrong {
		me := ""
		if name := ownTTY(); name != "" {
			// The request there names this terminal: the person can tell
			// it from one they did not start.
			me = " (it names this terminal, " + name + ")"
		}
		fmt.Fprint(tty, "cotty: a person is attached to this session. That terminal now asks whether to let this one in"+me+":\r\n"+
			"  press y there to allow it; that also copies the code to the clipboard. Then paste or type it here.\r\n")
	}
	const prompt = "Reattach code (shown at detach, or with ^] c in an attached client; Esc cancels): "
	fd := int(tty.Fd())
	old, terr := unix.IoctlGetTermios(fd, unix.TCGETS)
	if terr != nil {
		// Not a terminal we can set up: a plain line, echo as it is.
		fmt.Fprint(tty, prompt)
		line, err := bufio.NewReader(tty).ReadString('\n')
		fmt.Fprintln(tty)
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	t := *old
	// Byte by byte without echo; signals stay (Ctrl-C ends cotty).
	t.Lflag &^= unix.ECHO | unix.ICANON
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	_ = unix.IoctlSetTermios(fd, unix.TCSETS, &t)
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }()
	f := &codeField{}
	defer f.wipe()
	fmt.Fprint(tty, prompt)
	draw := func() { fmt.Fprint(tty, "\r\x1b[2K"+prompt+strings.Repeat("*", len(f.buf))) }
	note := func(msg string) {
		fmt.Fprint(tty, "\r\x1b[2K"+msg+"\r\n")
		draw()
	}
	buf := make([]byte, 64)
	defer clear(buf)
	for {
		select {
		case ok := <-p.Answers:
			if !ok {
				fmt.Fprint(tty, "\r\n")
				return "", ErrAttachRefused
			}
			note("cotty: allowed in the attached terminal; paste the code (it is on the clipboard if that terminal supports OSC 52) or type it")
		case <-p.Gone:
			fmt.Fprint(tty, "\r\n")
			return "", ErrAttachRefused
		default:
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, perr := unix.Poll(fds, 200)
		if perr != nil && !errors.Is(perr, unix.EINTR) {
			return "", perr
		}
		if n <= 0 {
			continue
		}
		k, rerr := unix.Read(fd, buf)
		if rerr != nil {
			if errors.Is(rerr, unix.EINTR) || errors.Is(rerr, unix.EAGAIN) {
				continue
			}
			return "", rerr
		}
		if k == 0 {
			return "", io.EOF
		}
		done, cancelled := f.feed(buf[:k])
		clear(buf[:k])
		switch {
		case cancelled:
			fmt.Fprint(tty, "\r\n")
			return "", ErrCodeCancelled
		case done:
			fmt.Fprint(tty, "\r\n")
			return string(f.buf), nil
		}
		draw()
	}
}

// codeField edits the reattach code typed at the prompt. It ignores
// escape sequences (arrow keys, bracketed paste markers): a lone Esc
// cancels, an Esc that starts a sequence in the same read does not.
type codeField struct {
	buf []byte
	// seq: inside an escape sequence (CSI or SS3) that continues in the
	// next read.
	seq byte
}

// maxCodeField bounds the field (a code is 11 characters with its dash).
const maxCodeField = 64

// feed applies one read; done means Enter, cancelled means Esc or
// Backspace on the empty field.
func (f *codeField) feed(p []byte) (done, cancelled bool) {
	for i := 0; i < len(p); i++ {
		c := p[i]
		if f.seq != 0 {
			// CSI ends with a byte in 0x40..0x7e; SS3 with the next byte.
			if f.seq == 'O' || (c >= 0x40 && c <= 0x7e) {
				f.seq = 0
			}
			continue
		}
		switch {
		case c == 0x1b:
			if i+1 < len(p) && (p[i+1] == '[' || p[i+1] == 'O') {
				f.seq = p[i+1]
				i++
				continue
			}
			return false, true
		case c == '\r' || c == '\n':
			return true, false
		case c == 0x7f || c == 0x08:
			if len(f.buf) == 0 {
				return false, true
			}
			f.buf[len(f.buf)-1] = 0
			f.buf = f.buf[:len(f.buf)-1]
		case c == 0x15: // Ctrl-U
			clear(f.buf)
			f.buf = f.buf[:0]
		case c >= 0x20 && c < 0x7f:
			if len(f.buf) < maxCodeField {
				f.buf = append(f.buf, c)
			}
		}
	}
	return false, false
}

func (f *codeField) wipe() {
	clear(f.buf[:cap(f.buf)])
	f.buf = nil
}

type client struct {
	opts    Options
	cl      *proto.Client
	rows    int
	cols    int
	filter  *filter
	emu     *localEmu
	session string
	status  proto.Status
	ui      uiState
	msgs    chan string
	// term is where the person's terminal bytes go (opts.Out).
	term io.Writer
	in   inputState
	// busySince is when a status draw first had to wait for the terminal
	// to leave a sequence.
	busySince time.Time
	// repaint asks the next draw to repaint the whole screen (after a
	// resize) instead of only the status line.
	repaint bool
	// resizes carries the latest session size to resizeSender (one slot:
	// a newer size replaces one not sent yet).
	resizes chan [2]int
	// ov is the overlay shown over the session (nil: none); overlay.go.
	ov *overlay
	// codes carries reattach codes fetched for an overlay.
	codes chan fetchedCode
	// copyOut is an OSC 52 copy waiting to be written to the person's
	// terminal (between the program's sequences); wiped once written.
	copyOut []byte
	// clip is what the client believes about the terminal's clipboard.
	clip clipSupport
	// closedReq holds the attach requests this client closed (answered,
	// or timed out on screen), so they are not shown again.
	closedReq map[int64]bool
	// answer and sendData replace the broker calls in tests (nil: the
	// broker).
	answer   func(id int64, accept bool)
	sendData func(p []byte)
}

// fetchedCode is a reattach code the client asked for: for the code
// overlay (req 0) or for the attach request req.
type fetchedCode struct {
	req  int64
	code []byte
}

// inputState follows the person's input across reads.
type inputState struct {
	prefix bool      // the hotkey prefix was typed
	paste  bool      // inside a bracketed paste (between ESC[200~ and ESC[201~)
	tail   [6]byte   // the last input bytes, to find paste markers split across reads
	last   time.Time // when the last input arrived
}

// Bracketed paste markers, sent by the person's terminal around pasted text.
var (
	pasteStart = []byte("\x1b[200~")
	pasteEnd   = []byte("\x1b[201~")
)

// pasteTimeout ends a paste whose end marker never came: a paste arrives
// as one burst, and a lost marker must not disable the hotkeys for good.
const pasteTimeout = 500 * time.Millisecond

// forceRedraw is how long the status line may wait for the terminal to
// leave a sequence (or a synchronized frame) before cotty cancels it.
const forceRedraw = 100 * time.Millisecond

func (a *client) write(p []byte) {
	if a.term == nil {
		a.term = a.opts.Out
	}
	_, _ = a.term.Write(p)
}

func (a *client) loop() (Result, error) {
	a.write([]byte("\x1b[0m\x1b[H\x1b[2J\x1b[?2004h"))
	a.write(a.filter.margins())
	a.resizes = make(chan [2]int, 1)
	defer close(a.resizes)
	go a.resizeSender()
	input := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := a.opts.In.Read(buf)
			if n > 0 {
				input <- append([]byte(nil), buf[:n]...)
				clear(buf[:n])
			}
			if err != nil {
				close(input)
				return
			}
		}
	}()
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(term)

	redraw := time.NewTimer(time.Hour)
	defer redraw.Stop()
	// schedule asks for a redraw within d. It never postpones a redraw
	// already due earlier, so a steady stream of output cannot starve the
	// status line.
	var due time.Time
	schedule := func(d time.Duration) {
		at := time.Now().Add(d)
		if !due.IsZero() && !at.Before(due) {
			return
		}
		due = at
		redraw.Reset(d)
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	_ = a.cl.Call(context.Background(), "state", nil, &a.status)
	schedule(10 * time.Millisecond)
	for {
		select {
		case p, ok := <-a.cl.Data():
			if !ok {
				return Result{}, fmt.Errorf("connection lost: %v", a.cl.Err())
			}
			a.output(p)
			schedule(20 * time.Millisecond)
		case ev, ok := <-a.cl.Events():
			if !ok {
				continue
			}
			switch ev.Event {
			case proto.EventStatus:
				var st proto.Status
				if json.Unmarshal(ev.Data, &st) == nil {
					a.status = st
					a.requestGone()
				}
			case proto.EventAttachRequest:
				var r proto.AttachRequest
				if json.Unmarshal(ev.Data, &r) == nil && r.ID > 0 {
					a.showRequest(r, time.Now())
				} else {
					a.note("attach request: ^] a allows, ^] x denies", 10*time.Second)
				}
			case proto.EventEnded:
				var e struct {
					ExitCode int `json:"exit_code"`
				}
				_ = json.Unmarshal(ev.Data, &e)
				// Drain the remaining output first.
			drain:
				for {
					select {
					case p, ok := <-a.cl.Data():
						if !ok {
							break drain
						}
						a.emu.write(p)
						a.write(a.filter.Write(p))
					case <-time.After(50 * time.Millisecond):
						break drain
					}
				}
				return Result{Ended: true, ExitCode: e.ExitCode}, nil
			}
			schedule(10 * time.Millisecond)
		case p, ok := <-input:
			if !ok {
				return Result{}, errors.New("terminal input closed")
			}
			if res, done := a.input(p, time.Now()); done {
				return res, nil
			}
			schedule(10 * time.Millisecond)
		case m := <-a.msgs:
			a.note(m, 6*time.Second)
			schedule(5 * time.Millisecond)
		case fc := <-a.codes:
			a.gotCode(fc, time.Now())
			schedule(5 * time.Millisecond)
		case <-winch:
			if r, c, err := termSize(a.opts.Out); err == nil && r >= 3 && c >= 10 {
				a.resize(r, c)
			}
			schedule(30 * time.Millisecond)
		case <-tick.C:
			a.tickOverlay(time.Now())
			schedule(5 * time.Millisecond)
		case <-term:
			return Result{}, errors.New("terminated")
		case <-redraw.C:
			due = time.Time{}
			if a.redraw(time.Now()) {
				schedule(20 * time.Millisecond)
			}
		}
	}
}

// resize follows a change of the person's terminal to rows x cols.
//
// The terminal has already laid out its screen for the new size, and how
// is up to it: many (VTE, kitty, foot, Konsole, iTerm2) rewrap every row
// on a width change, the status row included, which may then take two
// rows anywhere on the screen, and some pull lines back from their
// scrollback when the window grows. So the client does not try to clear
// what it drew before: it repaints the whole screen from its own copy of
// the session (localEmu) and draws the status line in the last row, as
// tmux and screen do. Lines a terminal rewrapped become the session's
// rows again, cut at the new width the program now sees too.
//
// The session is resized through resizeSender, in order: several quick
// changes end at the last size.
func (a *client) resize(rows, cols int) {
	a.rows, a.cols = rows, cols
	a.emu.resize(cols, rows-1)
	margins := a.filter.resize(rows - 1)
	if a.filter.idle() {
		// Keep the status row out of scrolling at once; the repaint
		// follows within a few milliseconds.
		a.write(margins)
	}
	a.repaint = true
	select {
	case <-a.resizes:
	default:
	}
	a.resizes <- [2]int{rows - 1, cols}
}

// resizeSender resizes the session to each size it gets, one call at a
// time, so the broker sees the sizes in the order the terminal had them.
func (a *client) resizeSender() {
	for sz := range a.resizes {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = a.cl.Call(ctx, "resize", map[string]int{"rows": sz[0], "cols": sz[1]}, nil)
		cancel()
	}
}

// redraw draws the status line when the terminal is between sequences.
// It reports true when the draw has to wait (try again shortly). After
// forceRedraw of waiting, the program's sequence (or synchronized frame)
// is cancelled and the line drawn anyway, so output that never leaves a
// sequence cannot freeze the lock indicator.
func (a *client) redraw(now time.Time) bool {
	if !a.filter.idle() {
		if a.busySince.IsZero() {
			a.busySince = now
		}
		if now.Sub(a.busySince) < forceRedraw {
			return true
		}
		abort := a.filter.abort()
		a.emu.write([]byte{0x18})
		a.write(abort)
	}
	a.busySince = time.Time{}
	if len(a.copyOut) > 0 {
		// Between the program's sequences: the OSC 52 copy goes to the
		// person's terminal only.
		a.write(a.copyOut)
		clear(a.copyOut)
		a.copyOut = nil
	}
	if a.repaint {
		a.repaint = false
		a.write(a.repaintBytes())
		return false
	}
	a.drawStatus()
	return false
}

// output passes a chunk of session output to the person's terminal. When
// the chunk may have erased or painted the status row, the status line is
// redrawn in the same write, so a forged row is not left on screen.
func (a *client) output(p []byte) {
	a.emu.write(p)
	out := a.filter.Write(p)
	touched := a.filter.takeTouched()
	switch {
	case !a.filter.idle():
	case a.repaint:
		a.repaint = false
		out = append(out, a.repaintBytes()...)
	case touched || a.ov != nil:
		// The overlay is drawn again after any output: the program may
		// have written where it is.
		out = append(out, a.statusBytes()...)
	}
	a.write(out)
}

// input handles one read of the person's input: hotkeys behind the
// prefix, the rest to the session. The prefix is ignored inside a
// bracketed paste, so pasted text cannot trigger hotkeys. Every buffer
// holding keystrokes is wiped on every path.
func (a *client) input(p []byte, now time.Time) (Result, bool) {
	defer clear(p)
	if a.ov != nil {
		// While the overlay is shown every key is its own: nothing reaches
		// the session, and pasted text answers nothing (overlay.key).
		a.in.prefix, a.ui.prefix = false, false
		a.overlayKey(p, now)
		return Result{}, false
	}
	in := &a.in
	if in.paste && now.Sub(in.last) > pasteTimeout {
		in.paste = false
	}
	in.last = now
	var fwd []byte
	flush := func() {
		if len(fwd) > 0 {
			if a.sendData != nil {
				a.sendData(fwd)
			} else {
				_ = a.cl.SendData(fwd)
			}
		}
		clear(fwd)
		fwd = fwd[:0]
	}
	defer flush()
	for _, c := range p {
		copy(in.tail[:], in.tail[1:])
		in.tail[len(in.tail)-1] = c
		if in.prefix {
			in.prefix = false
			a.ui.prefix = false
			if c == Prefix {
				fwd = append(fwd, Prefix)
				continue
			}
			flush()
			if res, done := a.hotkey(c); done {
				return res, true
			}
			continue
		}
		if c == Prefix && !in.paste {
			in.prefix = true
			a.ui.prefix = true
			continue
		}
		fwd = append(fwd, c)
		marker := false
		switch {
		case bytes.Equal(in.tail[:], pasteStart):
			in.paste, marker = true, true
		case bytes.Equal(in.tail[:], pasteEnd):
			in.paste, marker = false, true
		}
		if marker && !a.filter.paste && len(fwd) >= len(pasteStart) {
			// cotty keeps bracketed paste on; a program that did not ask
			// for it does not get the markers (when they arrived in one
			// read).
			n := len(fwd) - len(pasteStart)
			clear(fwd[n:])
			fwd = fwd[:n]
		}
	}
	in.wipeTail()
	return Result{}, false
}

// wipeTail keeps only the input bytes that may begin a paste marker split
// across reads, so keystrokes do not linger in memory.
func (in *inputState) wipeTail() {
	keep := 0
	for n := len(in.tail) - 1; n > 0; n-- {
		if bytes.Equal(in.tail[len(in.tail)-n:], pasteStart[:n]) {
			keep = n
			break
		}
	}
	clear(in.tail[:len(in.tail)-keep])
}

func (a *client) note(m string, d time.Duration) {
	a.ui.message, a.ui.msgUntil = m, time.Now().Add(d)
}

// call runs a broker op without blocking the loop; errors become notes.
func (a *client) call(op string, args any, ok string) {
	go func() {
		var res map[string]any
		err := a.cl.Call(context.Background(), op, args, &res)
		switch {
		case err != nil:
			a.msgs <- op + ": " + err.Error()
		case ok != "":
			a.msgs <- ok
		}
	}()
}

// hotkey handles the key typed after the prefix.
func (a *client) hotkey(c byte) (Result, bool) {
	st := a.status
	switch c {
	case 'k':
		a.call("keyboard", map[string]bool{"hold": st.Keyboard != proto.KeyboardHeld}, "")
	case 'p':
		a.call("private", map[string]bool{"on": !st.Private}, "")
	case 'y', 'n':
		a.call("confirm", map[string]bool{"accept": c == 'y'}, "")
	case 'a', 'x':
		// Always the oldest request, the one the status line shows.
		r, ok := oldestRequest(st.PendingAttach)
		if !ok {
			a.note("no attach request", 3*time.Second)
			break
		}
		a.call("approve", map[string]any{"request": r.ID, "accept": c == 'a'}, "")
	case 's':
		on := !st.Shared
		msg := "session hidden from agents"
		if on {
			msg = "session shared with agents"
		}
		a.call("share", map[string]bool{"on": on}, msg)
	case 'c':
		// The code is shown in the overlay, never on the status line.
		a.fetchCode(0)
	case 'd':
		var r struct {
			Code string `json:"code"`
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.cl.Call(ctx, "detach", nil, &r)
		return Result{Detached: true, Code: r.Code}, true
	case '?', 'h':
		a.note("^] then: k keyboard, p private, y/n confirm, a/x attach request, s share, c code (y copies it), d detach, ^] literal", 8*time.Second)
	default:
		a.note("unknown hotkey (^] ? for help)", 3*time.Second)
	}
	return Result{}, false
}

// drawStatus draws the status line in the last row and puts the cursor
// and the program's state back.
func (a *client) drawStatus() {
	a.write(a.statusBytes())
}

// statusBytes renders the status line draw (statusDraw).
func (a *client) statusBytes() []byte {
	x, y, visible := a.emu.cursor()
	return drawEnvelope(a.filter, statusRow(a.statusLine(), a.rows)+a.overlayDraw(), x, y, visible)
}

// overlayDraw renders the overlay, if one is shown.
func (a *client) overlayDraw() string {
	if a.ov == nil {
		return ""
	}
	return a.ov.render(a.rows, a.cols, time.Now())
}

// statusLine renders the status line for the terminal's width.
func (a *client) statusLine() string {
	a.ui.session = a.session
	a.ui.now = time.Now()
	return renderStatus(statusSegments(a.status, a.ui), a.cols)
}

// repaintBytes renders a repaint of the whole screen: every session row
// from the client's copy of the session, then the status line, inside
// the same envelope as a status draw (drawEnvelope).
func (a *client) repaintBytes() []byte {
	var b strings.Builder
	for row := 0; row < a.rows-1; row++ {
		b.WriteString("\x1b[0m\x1b[" + strconv.Itoa(row+1) + ";1H\x1b[2K")
		b.WriteString(a.emu.row(row))
	}
	b.WriteString(statusRow(a.statusLine(), a.rows))
	b.WriteString(a.overlayDraw())
	x, y, visible := a.emu.cursor()
	return drawEnvelope(a.filter, b.String(), x, y, visible)
}

// statusRow draws line in row rows, erased first: after a resize the row
// may still hold cells beyond the line's width.
func statusRow(line string, rows int) string {
	return "\x1b[0m\x1b[" + strconv.Itoa(rows) + ";1H\x1b[2K" + line
}

// statusDraw builds the draw of line in row rows, then puts the cursor at
// x, y (session coordinates, 0-based).
func statusDraw(f *filter, line string, rows, x, y int, visible bool) []byte {
	return drawEnvelope(f, statusRow(line, rows), x, y, visible)
}

// drawEnvelope wraps a draw of cotty's own (the status line, a repaint).
// Before it, it resets what the program may have left that would move or
// garble the draw: origin mode, insert mode, the G0 charset and locking
// shift, the pen; and it turns autowrap off, so a line that is wider than
// the terminal (the terminal changed size and the client does not know
// yet) is cut at the last column instead of wrapping onto another row.
// After it, it re-sends the program's scroll margins, restores those
// modes, autowrap, the charset, the pen and the cursor at x, y (session
// coordinates, 0-based), and keeps bracketed paste on.
func drawEnvelope(f *filter, body string, x, y int, visible bool) []byte {
	var b strings.Builder
	b.WriteString("\x1b[?25l\x1b(B\x0f\x1b[4l\x1b[?7l")
	if f.origin {
		b.WriteString("\x1b[?6l")
	}
	b.WriteString(body)
	b.Write(f.curMargins())
	row := y + 1
	if f.origin {
		b.WriteString("\x1b[?6h")
		row = max(1, row-(clamp(f.top, 1, f.rows)-1))
	}
	if f.g0 != nil {
		b.Write(f.g0)
	}
	switch f.shift {
	case 1:
		b.WriteByte(0x0e)
	case 2:
		b.WriteString("\x1bn")
	case 3:
		b.WriteString("\x1bo")
	}
	if f.insert {
		b.WriteString("\x1b[4h")
	}
	if !f.nowrap {
		b.WriteString("\x1b[?7h")
	}
	b.WriteString("\x1b[?2004h")
	b.Write(f.pen())
	b.WriteString("\x1b[" + strconv.Itoa(row) + ";" + strconv.Itoa(x+1) + "H")
	if visible {
		b.WriteString("\x1b[?25h")
	}
	return []byte(b.String())
}

// cleanup leaves the person's terminal usable.
func (a *client) cleanup() {
	a.ov.wipe()
	a.ov = nil
	clear(a.copyOut)
	var b strings.Builder
	b.WriteString("\x1b[r\x1b[0m")
	if a.emu.alt() {
		b.WriteString("\x1b[?1049l")
	}
	b.WriteString("\x1b[?1l\x1b>\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?25h")
	b.WriteString("\x1b[" + strconv.Itoa(a.rows) + ";1H\x1b[2K\r\n")
	a.write([]byte(b.String()))
}

// localEmu mirrors the session screen to know where the cursor is when
// the status line has been drawn.
type localEmu struct {
	e *vt.Emulator
	w int
	h int
}

func newLocalEmu(w, h int) *localEmu {
	l := &localEmu{w: w, h: h}
	l.reset()
	return l
}

func (l *localEmu) reset() {
	if l.e != nil {
		stopEmu(l.e)
	}
	l.e = vt.NewEmulator(l.w, l.h)
	l.e.SetScrollbackSize(1)
	go func(e *vt.Emulator) { _, _ = io.Copy(io.Discard, e) }(l.e)
}

func (l *localEmu) write(p []byte) {
	defer func() {
		if recover() != nil {
			l.reset()
		}
	}()
	_, _ = l.e.Write(p)
	l.e.ClearScrollback()
}

// resize resizes the copy of the session. A terminal that gets shorter
// keeps the cursor's row on screen and lets the rows above it go (into
// its scrollback); the emulator would cut the bottom rows instead, the
// cursor's own among them, so the main screen is scrolled up first. The
// alternate screen is left as it is: its program redraws it.
func (l *localEmu) resize(w, h int) {
	defer func() {
		if recover() != nil {
			l.reset()
		}
	}()
	if p := l.e.CursorPosition(); !l.e.IsAltScreen() && p.Y >= h && h > 0 {
		// SU scrolls the scroll region up and leaves the cursor where it
		// is; Resize then keeps it on the last row, which holds its row.
		_, _ = l.e.Write([]byte("\x1b[" + strconv.Itoa(p.Y-h+1) + "S"))
		l.e.ClearScrollback()
	}
	l.w, l.h = w, h
	l.e.Resize(w, h)
}

// row renders row y of the copy for a repaint: text and SGR only (no
// hyperlinks, no control characters, whatever the emulator holds), each
// wide character whole or, at the right edge, replaced by a space. It
// ends with the pen reset.
func (l *localEmu) row(y int) (out string) {
	defer func() {
		if recover() != nil {
			out = "\x1b[0m"
		}
	}()
	var b strings.Builder
	var pen uv.Style
	for x := 0; x < l.w; {
		c := l.e.CellAt(x, y)
		if c == nil {
			break
		}
		if c.IsZero() {
			// The second half of a wide character (drawn with it), or a
			// half left alone by a resize.
			x++
			continue
		}
		w := max(c.Width, 1)
		text := cellText(c.Content)
		if text == "" || x+w > l.w {
			text, w = " ", 1
		}
		if !c.Style.Equal(&pen) {
			b.WriteString(c.Style.Diff(&pen))
			pen = c.Style
		}
		b.WriteString(text)
		x += w
	}
	b.WriteString("\x1b[0m")
	return b.String()
}

// cellText drops control characters from a cell's content.
func cellText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func (l *localEmu) cursor() (int, int, bool) {
	p := l.e.CursorPosition()
	return min(max(p.X, 0), l.w-1), min(max(p.Y, 0), l.h-1), !l.e.CursorHidden()
}

func (l *localEmu) alt() bool { return l.e.IsAltScreen() }

func termSize(f *os.File) (int, int, error) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, err
	}
	return int(ws.Row), int(ws.Col), nil
}

// makeRaw puts the terminal in raw mode and returns the restore function.
func makeRaw(f *os.File) (func(), error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	t.Oflag &^= unix.OPOST
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	t.Cflag &^= unix.CSIZE | unix.PARENB
	t.Cflag |= unix.CS8
	t.Cc[unix.VMIN] = 1
	t.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &t); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }, nil
}

// stopEmu ends the emulator's reply reader. It closes the reply pipe
// directly: vt.Emulator.Close writes a field that Read reads without a
// lock (a data race in x/vt v0.1.0).
func stopEmu(e *vt.Emulator) {
	if c, ok := e.InputPipe().(io.Closer); ok {
		_ = c.Close()
	}
}
