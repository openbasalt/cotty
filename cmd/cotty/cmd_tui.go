package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/cancelreader"
	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/openbasalt/cotty/internal/confine"
	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
	"github.com/openbasalt/cotty/internal/session"
	"github.com/openbasalt/cotty/internal/tui"
)

func init() {
	register(command{name: "tui", summary: "session manager: list, start, attach to, end and share sessions (also `cotty` alone)",
		run: runTUI})
}

// The session manager is a client of the brokers with the role each
// broker gives this process (docs/security.md, The session manager):
//
//   - the list: one connection per session with the info role. A broker
//     that classifies this process as a person answers with the person's
//     view (what waits for the person included) and keeps the connection
//     open for info events (op watch); to anything else it answers as to
//     an agent, and the manager asks again every few seconds.
//   - attach (a, Enter), new (n), end (e), share and hide (s): the
//     manager leaves the screen and runs `cotty attach`, `cotty new`,
//     `cotty kill` or `cotty share` from its own binary on the terminal,
//     with their admission (person classification, the reattach code,
//     the attached person's approval, the creator token).
//
// The manager itself holds no secret: no reattach code, no unmasked
// output, no keystroke of a session. It stays an ordinary process, which
// the brokers can classify (a process that made itself not dumpable
// cannot be: its /proc/PID/exe is not readable), and its commands harden
// themselves as they do when typed at a prompt. Nothing here gives a role
// the broker would not give the same command typed at a prompt. Inside
// `cotty agent` the manager does not start.

func runTUI(args []string) int {
	if len(args) > 0 {
		return fail("usage: cotty tui (no arguments)")
	}
	if why, ok := insideAgent(); ok {
		return fail("the session manager does not run inside cotty agent (%s): an agent does not manage the person's sessions", why)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return fail("the session manager needs a terminal; `cotty ls` lists the sessions")
	}
	exe, err := os.Executable()
	if err != nil {
		return fail("%v", err)
	}
	dir, err := session.Dir()
	if err != nil {
		return fail("%v", err)
	}
	u := &tuiApp{dir: dir, exe: exe, out: os.Stdout}
	u.m.NoColor = os.Getenv("NO_COLOR") != ""
	u.localLimited, u.localWhy = localLimited(dir)
	u.w = newWatchers(dir)
	defer u.w.stopAll()
	if err := u.enter(); err != nil {
		return fail("%v", err)
	}
	defer u.leave()
	return u.loop()
}

// insideAgent reports whether this process runs inside `cotty agent`'s
// confinement: pid 1 of its pid namespace is the init stage, or it is in
// an agent cgroup, or the agent's environment is set.
func insideAgent() (string, bool) {
	if b, err := os.ReadFile("/proc/1/cmdline"); err == nil {
		argv := strings.Split(string(b), "\x00")
		if len(argv) > 1 && argv[1] == confine.StageInit {
			return "its pid namespace was made by cotty agent", true
		}
	}
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if parts := strings.SplitN(l, ":", 3); len(parts) == 3 && peer.IsAgentCgroup(parts[2]) {
				return "agent cgroup " + filepath.Base(parts[2]), true
			}
		}
	}
	for _, v := range []string{"COTTY_AGENT_DIR", "COTTY_AGENT"} {
		if os.Getenv(v) != "" {
			return "$" + v + " is set", true
		}
	}
	return "", false
}

// localLimited reports whether this terminal is a cotty session's: the
// brokers do not count a process in it as a person, so the manager shows
// what an agent may see and offers no person action. The brokers decide;
// this only says why before any broker answered.
func localLimited(dir string) (bool, string) {
	st, err := peer.ReadStat(os.Getpid())
	if err == nil && st.TTYNr != 0 {
		names, _ := session.Names(dir)
		for _, n := range names {
			if m, err := session.ReadMeta(session.PathsFor(dir, n).Meta); err == nil && m.PTSRdev == st.TTYNr {
				return true, "this terminal is cotty session " + n + "'s; open the manager in a terminal of your own"
			}
		}
	}
	if s := os.Getenv("COTTY_SESSION"); s != "" {
		return true, "this runs inside cotty session " + s + "; open the manager in a terminal of your own"
	}
	return false, ""
}

type tuiApp struct {
	dir          string
	exe          string
	out          *os.File
	m            tui.Model
	w            *watchers
	localLimited bool
	localWhy     string

	old   *term.State
	keys  *keyReader
	winch chan os.Signal
	quit  chan os.Signal
}

// enter takes the terminal: raw mode, the alternate screen, no cursor.
func (u *tuiApp) enter() error {
	old, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		return err
	}
	u.old = old
	_, _ = u.out.WriteString("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J")
	u.keys, err = startKeys()
	if err != nil {
		u.leave()
		return err
	}
	return nil
}

// leave gives the terminal back as it was.
func (u *tuiApp) leave() {
	if u.keys != nil {
		u.keys.stop()
		u.keys = nil
	}
	_, _ = u.out.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	if u.old != nil {
		_ = term.Restore(int(os.Stdin.Fd()), u.old)
		u.old = nil
	}
}

func (u *tuiApp) size() {
	if w, h, err := term.GetSize(int(u.out.Fd())); err == nil {
		u.m.Width, u.m.Height = w, h
	}
}

func (u *tuiApp) draw() {
	u.size()
	u.m.Now = time.Now()
	lines := u.m.Render()
	var b strings.Builder
	b.WriteString("\x1b[?2026h\x1b[H")
	for i, l := range lines {
		b.WriteString(l)
		b.WriteString("\x1b[0m")
		if ansi.StringWidth(l) < u.m.Width {
			// Not after a full row: with the cursor on the last column an
			// erase would take the row's last character with it.
			b.WriteString("\x1b[K")
		}
		if i < len(lines)-1 {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\x1b[J\x1b[?2026l")
	_, _ = u.out.WriteString(b.String())
}

// refresh copies the watchers' state into the model.
func (u *tuiApp) refresh() {
	rows := u.w.snapshot()
	anyPerson, answered := false, false
	for _, r := range rows {
		anyPerson = anyPerson || r.Person
		answered = answered || r.Info != nil || r.Note != ""
	}
	switch {
	case u.localLimited:
		u.m.Limited, u.m.LimitedWhy = true, u.localWhy
	case answered && !anyPerson:
		u.m.Limited = true
		u.m.LimitedWhy = "no session counts this process as a person (a cotty binary other than the one that started them, " +
			"or a terminal the brokers do not trust)"
	default:
		u.m.Limited = false
	}
	u.m.SetRows(rows)
}

func (u *tuiApp) loop() int {
	u.winch = make(chan os.Signal, 1)
	signal.Notify(u.winch, syscall.SIGWINCH)
	defer signal.Stop(u.winch)
	u.quit = make(chan os.Signal, 1)
	signal.Notify(u.quit, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer signal.Stop(u.quit)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	u.w.sync()
	u.refresh()
	for {
		u.draw()
		select {
		case p, ok := <-u.keys.ch:
			if !ok {
				return 0
			}
			for _, k := range tui.Decode(p) {
				if quit := u.act(u.m.Key(k)); quit {
					return 0
				}
			}
			clear(p)
		case <-u.w.dirty:
			u.refresh()
		case <-u.winch:
		case <-tick.C:
			u.w.sync()
		case <-u.quit:
			return 0
		}
	}
}

// act runs what the model asked for; it reports true to quit.
func (u *tuiApp) act(a tui.Action) bool {
	switch a.Kind {
	case tui.ActQuit:
		return true
	case tui.ActRefresh:
		u.m.Message = ""
		u.w.sync()
		u.refresh()
	case tui.ActAttach:
		note := "attaching to " + a.Name + " (^] d detaches back to the session manager)"
		if s, ok := u.m.Current(); ok && s.Name == a.Name && s.Info != nil && s.Info.Persons > 0 {
			// Said before the code prompt: where the code comes from.
			note = "attaching to " + a.Name + ", which a person is attached to: that terminal is asked to let this one in " +
				"(y there allows it and copies the code to the clipboard; ^] c there shows the code). Esc, or Backspace " +
				"on the empty field, cancels. ^] d detaches back to the session manager"
		}
		return u.run(true, note, "attach", a.Name)
	case tui.ActNew:
		args := []string{"new"}
		if a.New.Name != "" {
			args = append(args, "--name", a.New.Name)
		}
		if a.New.Shared {
			args = append(args, "--ai")
		}
		if a.New.Confirm {
			args = append(args, "--policy", "confirm")
		}
		if a.New.RequireConfined {
			args = append(args, "--require-confined")
		}
		if a.New.Detached {
			args = append(args, "-d")
		}
		if a.New.Name != "" {
			u.m.Select(a.New.Name)
		}
		return u.run(true, "starting a session (^] d detaches back to the session manager)", args...)
	case tui.ActEnd:
		return u.run(false, "ending "+a.Name, "kill", a.Name)
	case tui.ActShare:
		args := []string{"share", a.Name}
		if !a.On {
			args = []string{"share", "--off", a.Name}
		}
		return u.run(false, "", args...)
	case tui.ActAgentCmd:
		// The clipboard, where the terminal lets a program set it (OSC 52);
		// the command is on screen in any case.
		_, _ = u.out.WriteString("\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(a.Text)) + "\x07")
		msg := "copied where the terminal allows: " + a.Text + "<agent cli>"
		if s, ok := u.m.Current(); ok && s.Info != nil && !s.Info.Shared {
			msg += "; the session is hidden from agents: s shares it"
		}
		u.m.Message = msg
	}
	return false
}

// run leaves the manager's screen and runs a cotty command from this
// binary on the terminal, as typed at a prompt: it reads the reattach
// code (with echo off) and prints its result there. With pause the
// manager waits for a key before it takes the screen back, so what the
// command printed last (the reattach code at a detach) can be read;
// without, the command's output becomes the manager's message (a code
// is never in it: share and kill do not print one). It reports true when
// the manager was asked to quit meanwhile (SIGTERM, SIGHUP).
func (u *tuiApp) run(pause bool, note string, args ...string) bool {
	u.leave()
	// A clean screen: the command's prompt starts at the top left, not
	// after what an earlier command left there.
	_, _ = u.out.WriteString("\x1b[H\x1b[2J")
	if note != "" {
		fmt.Fprintln(u.out, "cotty: "+note)
	}
	cmd := exec.Command(u.exe, args...)
	cmd.Args[0] = "cotty"
	cmd.Stdin = os.Stdin
	var buf bytes.Buffer
	if pause {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	} else {
		cmd.Stdout, cmd.Stderr = &buf, &buf
	}
	err := cmd.Run()
	var ee *exec.ExitError
	if pause && errors.As(err, &ee) && ee.ExitCode() == exitCancelled {
		// The person cancelled at the code prompt (Esc): straight back.
		pause = false
	}
	quit := false
	// The command shares the terminal's foreground group: a Ctrl-C there
	// reached this process too and is not a request to quit.
drain:
	for {
		select {
		case sig := <-u.quit:
			if sig != syscall.SIGINT {
				quit = true
			}
		default:
			break drain
		}
	}
	if pause && !quit {
		fmt.Fprint(u.out, "\r\n[any key: back to the session manager] ")
		if old, rerr := term.MakeRaw(int(os.Stdin.Fd())); rerr == nil {
			b := make([]byte, 16)
			_, _ = os.Stdin.Read(b)
			_ = term.Restore(int(os.Stdin.Fd()), old)
		}
	}
	if eerr := u.enter(); eerr != nil {
		fmt.Fprintf(os.Stderr, "cotty: %v\n", eerr)
		return true
	}
	msg := strings.TrimSpace(buf.String())
	if i := strings.LastIndex(msg, "\n"); i >= 0 {
		msg = strings.TrimSpace(msg[i+1:])
	}
	switch {
	case !pause && msg != "":
		u.m.Message = strings.TrimPrefix(msg, "cotty: ")
	case err != nil && !pause:
		u.m.Message = args[0] + ": " + err.Error()
	case pause:
		u.m.Message = ""
	}
	u.w.sync()
	u.refresh()
	return quit
}

// keyReader reads the terminal until stopped, without keeping a read
// pending afterwards (the attach client reads the terminal next).
type keyReader struct {
	cr   cancelreader.CancelReader
	ch   chan []byte
	done chan struct{}
	quit chan struct{}
}

func startKeys() (*keyReader, error) {
	cr, err := cancelreader.NewReader(os.Stdin)
	if err != nil {
		return nil, err
	}
	k := &keyReader{cr: cr, ch: make(chan []byte, 16), done: make(chan struct{}), quit: make(chan struct{})}
	go func() {
		defer close(k.done)
		defer close(k.ch)
		buf := make([]byte, 1024)
		for {
			n, err := cr.Read(buf)
			if n > 0 {
				select {
				case k.ch <- append([]byte(nil), buf[:n]...):
				case <-k.quit:
				}
				clear(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return k, nil
}

func (k *keyReader) stop() {
	close(k.quit)
	k.cr.Cancel()
	select {
	case <-k.done:
	case <-time.After(time.Second):
	}
	_ = k.cr.Close()
}

// watchers keeps one broker connection per session and the last info
// each gave.
type watchers struct {
	dir   string
	mu    sync.Mutex
	rows  map[string]*watched
	dirty chan struct{}
	ino   *os.File
}

type watched struct {
	info   *proto.Info
	note   string
	person bool
	stop   chan struct{}
}

func newWatchers(dir string) *watchers {
	w := &watchers{dir: dir, rows: map[string]*watched{}, dirty: make(chan struct{}, 1)}
	w.watchDir()
	return w
}

func (w *watchers) poke() {
	select {
	case w.dirty <- struct{}{}:
	default:
	}
}

// watchDir asks the kernel for the directory's changes (a session
// starts or ends: its socket appears or goes), so the list follows
// without polling. Without inotify the 30 s tick and r still rescan.
func (w *watchers) watchDir() {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return
	}
	if _, err := unix.InotifyAddWatch(fd, w.dir, unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_TO|unix.IN_MOVED_FROM); err != nil {
		_ = unix.Close(fd)
		return
	}
	w.ino = os.NewFile(uintptr(fd), "inotify")
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := w.ino.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				w.sync()
			}
		}
	}()
}

func (w *watchers) has(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.rows[name]
	return ok
}

// sync starts a watcher for each new session and stops those whose
// socket is gone.
func (w *watchers) sync() {
	names, err := session.Names(w.dir)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	w.mu.Lock()
	for _, n := range names {
		seen[n] = true
		if _, ok := w.rows[n]; !ok {
			st := &watched{stop: make(chan struct{})}
			w.rows[n] = st
			go w.run(n, st)
		}
	}
	changed := false
	for n, st := range w.rows {
		if !seen[n] {
			close(st.stop)
			delete(w.rows, n)
			changed = true
		}
	}
	w.mu.Unlock()
	if changed {
		w.poke()
	}
}

func (w *watchers) stopAll() {
	if w.ino != nil {
		_ = w.ino.Close()
	}
	w.mu.Lock()
	for n, st := range w.rows {
		close(st.stop)
		delete(w.rows, n)
	}
	w.mu.Unlock()
}

func (w *watchers) snapshot() []tui.Session {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]tui.Session, 0, len(w.rows))
	for n, st := range w.rows {
		s := tui.Session{Name: n, Note: st.note, Person: st.person}
		if st.info != nil {
			i := *st.info
			s.Info = &i
		}
		out = append(out, s)
	}
	return out
}

func (w *watchers) set(st *watched, info *proto.Info, note string, person bool) {
	w.mu.Lock()
	st.info, st.note, st.person = info, note, person
	w.mu.Unlock()
	w.poke()
}

// run follows one session until its socket goes or the manager stops:
// live info events where the broker counts this process as a person, an
// info answer every few seconds otherwise.
func (w *watchers) run(name string, st *watched) {
	sock := session.PathsFor(w.dir, name).Socket
	wait := func(d time.Duration) bool {
		select {
		case <-st.stop:
			return false
		case <-time.After(d):
			return true
		}
	}
	for {
		select {
		case <-st.stop:
			return
		default:
		}
		cl, err := proto.Dial(sock)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) && brokerGone(w.dir, name) {
				// The broker is gone and left its socket (cotty ls cleans
				// up the same way).
				p := session.PathsFor(w.dir, name)
				_ = os.Remove(p.Socket)
				_ = os.Remove(p.Meta)
				w.sync()
				return
			}
			w.set(st, nil, err.Error(), false)
			if !wait(3 * time.Second) {
				return
			}
			continue
		}
		if !w.follow(cl, st) || !wait(3*time.Second) {
			return
		}
	}
}

// brokerGone reports whether the broker the session's metadata names no
// longer runs (a broker that is starting may refuse a connection for a
// moment).
func brokerGone(dir, name string) bool {
	m, err := session.ReadMeta(session.PathsFor(dir, name).Meta)
	if err != nil || m.BrokerPID <= 0 {
		return true
	}
	st, err := peer.ReadStat(m.BrokerPID)
	return err != nil || st.State == "Z" || (m.BrokerStart != 0 && st.StartTime != m.BrokerStart)
}

// follow runs one connection; it reports false when the manager stops.
func (w *watchers) follow(cl *proto.Client, st *watched) bool {
	defer cl.Close()
	go func() {
		select {
		case <-st.stop:
			_ = cl.Close()
		case <-cl.Done():
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, err := cl.Hello(ctx, proto.Hello{Role: proto.RoleInfo, Client: "cotty-tui"})
	if err != nil {
		w.set(st, nil, strings.TrimPrefix(lsRefusal(err), "no details: "), false)
		return true
	}
	// watch before info: an info connection that does not watch is closed
	// after its info answer. A broker older than watch, or one that does
	// not count this process as a person, gets polled instead.
	watching := h.Person && cl.Call(ctx, "watch", nil, nil) == nil
	var info proto.Info
	if err := cl.Call(ctx, "info", nil, &info); err != nil {
		w.set(st, nil, strings.TrimPrefix(lsRefusal(err), "no details: "), false)
		return true
	}
	w.set(st, &info, "", h.Person)
	if !watching {
		return true
	}
	cancel()
	for ev := range cl.Events() {
		if ev.Event != proto.EventInfo {
			continue
		}
		var i proto.Info
		if json.Unmarshal(ev.Data, &i) == nil {
			w.set(st, &i, "", true)
		}
	}
	select {
	case <-st.stop:
		return false
	default:
	}
	return true
}
