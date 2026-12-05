package attach

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

const testCode = "K7Q2M-9XWZT"

func TestOverlayCodeKeys(t *testing.T) {
	now := time.Now()
	o := newCodeOverlay("work", []byte(testCode), clipSupport{name: "this terminal"}, now)
	if got := o.key([]byte("y"), now); got != ovCopy {
		t.Fatalf("y: %v, want copy", got)
	}
	if got := o.key([]byte("\r"), now); got != ovCopy {
		t.Fatalf("Enter: %v, want copy", got)
	}
	o.copied = "Copied"
	// After a copy, y closes like any other key.
	if got := o.key([]byte("y"), now); got != ovDismiss {
		t.Fatalf("y after copy: %v, want dismiss", got)
	}
	o.copied = ""
	for _, k := range []string{"x", "q", "\x1b", "\x1b[A", " ", "\x1d", "yy"} {
		if got := o.key([]byte(k), now); got != ovDismiss {
			t.Errorf("%q: %v, want dismiss", k, got)
		}
	}
	if o.expired(now.Add(codeOverlayFor - time.Second)) {
		t.Error("expired before its time")
	}
	if !o.expired(now.Add(codeOverlayFor)) {
		t.Error("not expired after codeOverlayFor")
	}
	o.wipe()
	if o.code != nil {
		t.Error("wipe kept the code")
	}
}

func TestOverlayRequestKeys(t *testing.T) {
	now := time.Now()
	r := proto.AttachRequest{ID: 7, PID: 4242, Exe: "/usr/bin/cotty", TTY: "pts/7", Chain: []string{"4200 bash", "4100 kitty"},
		Deadline: now.Add(30 * time.Second).UTC().Format(time.RFC3339), Kind: proto.AttachKindCode}
	o := newRequestOverlay("work", r, clipSupport{}, now)
	// Typing in the session when the request appears answers nothing.
	if got := o.key([]byte("y"), now.Add(requestArm/2)); got != ovNone {
		t.Fatalf("y before the request is armed: %v, want none", got)
	}
	later := now.Add(requestArm + time.Millisecond)
	cases := map[string]overlayAction{
		"y": ovAllow, "Y": ovAllow,
		"n": ovDeny, "N": ovDeny, "\x1b": ovDeny, "\r": ovDeny, "\n": ovDeny,
		"a": ovNone, "x": ovNone, " ": ovNone, "\x1d": ovNone,
		// Sequences and pastes are never an answer.
		"\x1b[A": ovNone, "\x1b[200~y\x1b[201~": ovNone, "yes": ovNone, "ny": ovNone,
	}
	for k, want := range cases {
		if got := o.key([]byte(k), later); got != want {
			t.Errorf("%q: %v, want %v", k, got, want)
		}
	}
	// The countdown ends at the request's deadline.
	if o.expired(now.Add(29 * time.Second)) {
		t.Error("expired before the deadline")
	}
	if !o.expired(now.Add(31 * time.Second)) {
		t.Error("not expired after the deadline")
	}
	// A later description of the same request (the code was proven)
	// changes the kind and the text.
	r2 := r
	r2.Kind = ""
	r2.Deadline = now.Add(60 * time.Second).UTC().Format(time.RFC3339)
	o.update(r2, now)
	_, body := o.lines(now)
	if !strings.Contains(strings.Join(body, "\n"), "already entered the code") {
		t.Errorf("updated request text: %q", body)
	}
	o.update(proto.AttachRequest{ID: 8}, now)
	if o.req.ID != 7 {
		t.Error("an update of another request replaced this one")
	}
}

func TestOverlayRenderFits(t *testing.T) {
	now := time.Now()
	r := proto.AttachRequest{ID: 3, PID: 99, Exe: "/usr/bin/cotty\x1b[2J", TTY: "pts/4\x07", Chain: []string{"98 b\x1bash", "1 systemd"},
		Kind: proto.AttachKindCode, Deadline: now.Add(time.Minute).UTC().Format(time.RFC3339)}
	for _, o := range []*overlay{
		newCodeOverlay("work", []byte(testCode), detectClipboard(func(string) string { return "" }), now),
		newRequestOverlay("a-long-session-name-that-goes-on", r, clipSupport{}, now),
	} {
		for _, sz := range [][2]int{{24, 80}, {10, 40}, {6, 20}, {3, 12}, {2, 10}, {50, 200}} {
			out := o.render(sz[0], sz[1], now)
			// Only cursor moves, SGR and text.
			plain := stripCSI(out)
			for _, c := range plain {
				if c < 0x20 || c == 0x7f {
					t.Fatalf("%dx%d: control character %q in the draw %q", sz[0], sz[1], c, out)
				}
			}
			for _, line := range drawnLines(out) {
				if line.row >= sz[0] || line.row < 1 {
					t.Errorf("%dx%d: drew on row %d (status row %d)", sz[0], sz[1], line.row, sz[0])
				}
				if line.col-1+cells(line.text) > sz[1] {
					t.Errorf("%dx%d: line wider than the terminal: col %d %q", sz[0], sz[1], line.col, line.text)
				}
			}
		}
	}
	o := newCodeOverlay("work", []byte(testCode), clipSupport{}, now)
	if out := o.render(24, 80, now); !strings.Contains(stripCSI(out), testCode) {
		t.Errorf("the code is not in the draw: %q", stripCSI(out))
	}
	// Even a very short terminal keeps the code.
	if out := o.render(4, 30, now); !strings.Contains(stripCSI(out), testCode) {
		t.Errorf("4x30: the code is not in the draw: %q", stripCSI(out))
	}
}

// drawn is one text run of a draw at a cursor position.
type drawn struct {
	row, col int
	text     string
}

// drawnLines splits a draw into its text runs by cursor position.
func drawnLines(s string) []drawn {
	var out []drawn
	for _, part := range strings.Split(s, "\x1b[")[1:] {
		end := strings.IndexAny(part, "Hm")
		if end < 0 {
			continue
		}
		if part[end] == 'H' {
			var r, c int
			if _, err := sscanRowCol(part[:end], &r, &c); err == nil {
				out = append(out, drawn{row: r, col: c})
			}
		}
		if len(out) > 0 {
			out[len(out)-1].text += part[end+1:]
		}
	}
	return out
}

func sscanRowCol(s string, r, c *int) (int, error) {
	f := strings.SplitN(s, ";", 2)
	if len(f) != 2 {
		return 0, errBadPos
	}
	var err error
	if *r, err = atoiErr(f[0]); err != nil {
		return 0, err
	}
	if *c, err = atoiErr(f[1]); err != nil {
		return 0, err
	}
	return 2, nil
}

type posErr struct{}

func (posErr) Error() string { return "bad position" }

var errBadPos = posErr{}

func atoiErr(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errBadPos
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, errBadPos
		}
		n = n*10 + int(ch-'0')
	}
	return n, nil
}

// stripCSI removes CSI sequences (cursor moves, SGR) from a draw.
func stripCSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestOSC52(t *testing.T) {
	got := string(osc52([]byte(testCode)))
	want := "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(testCode)) + "\x07"
	if got != want {
		t.Fatalf("osc52 = %q, want %q", got, want)
	}
}

func TestDetectClipboard(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		env       func(string) string
		known, ok bool
		in        string
	}{
		{env("KITTY_WINDOW_ID", "1"), true, true, "kitty"},
		{env("TERM", "foot"), true, true, "foot"},
		{env("TERM_PROGRAM", "WezTerm"), true, true, "WezTerm"},
		{env("VTE_VERSION", "7800"), true, false, "does not support"},
		{env("TERM", "xterm-256color"), false, false, "unknown"},
		{env("KITTY_WINDOW_ID", "1", "TMUX", "/tmp/tmux"), false, false, "set-clipboard"},
	}
	for _, c := range cases {
		got := detectClipboard(c.env)
		if got.known != c.known || got.ok != c.ok || !strings.Contains(got.copiedLine(), c.in) {
			t.Errorf("%+v: line %q, want known %v ok %v containing %q", got, got.copiedLine(), c.known, c.ok, c.in)
		}
	}
}

func TestCodeField(t *testing.T) {
	type step struct {
		in              string
		done, cancelled bool
		buf             string
	}
	cases := [][]step{
		{{in: "k7q2m-9xwzt\r", done: true, buf: "k7q2m-9xwzt"}},
		{{in: "\x1b", cancelled: true}},
		{{in: "\x7f", cancelled: true}},
		{{in: "ab", buf: "ab"}, {in: "\x7f", buf: "a"}, {in: "\x7f", buf: ""}, {in: "\x7f", cancelled: true}},
		// Arrow keys and paste markers are not Esc, and add nothing.
		{{in: "\x1b[A\x1b[D", buf: ""}, {in: "\x1b[200~K7Q2M\x1b[201~", buf: "K7Q2M"}},
		// A sequence split across reads.
		{{in: "a\x1b[", buf: "a"}, {in: "1;5C", buf: "a"}},
		{{in: "abc\x15", buf: ""}, {in: "x\n", done: true, buf: "x"}},
	}
	for i, steps := range cases {
		f := &codeField{}
		for j, s := range steps {
			done, cancelled := f.feed([]byte(s.in))
			if done != s.done || cancelled != s.cancelled {
				t.Errorf("case %d step %d (%q): done %v cancelled %v", i, j, s.in, done, cancelled)
			}
			if !done && !cancelled || done {
				if string(f.buf) != s.buf && (s.buf != "" || len(f.buf) != 0) {
					t.Errorf("case %d step %d (%q): field %q, want %q", i, j, s.in, f.buf, s.buf)
				}
			}
		}
	}
}

// overlayClient is an attach client without a broker (resizeClient) whose
// answers to attach requests are recorded.
func overlayClient(rows, cols int) (*client, *reflowTerm, *[]string) {
	a, term := resizeClient(rows, cols, proto.Status{State: proto.State{Assurance: "confined", Shared: true}})
	a.codes = make(chan fetchedCode, 4)
	a.msgs = make(chan string, 8)
	var answers []string
	a.answer = func(id int64, accept bool) {
		answers = append(answers, itoa(int(id))+map[bool]string{true: " yes", false: " no"}[accept])
	}
	return a, term, &answers
}

// TestOverlayOnScreen draws the code overlay over a session screen,
// follows a resize, copies the code and closes it: the code is drawn in
// the person's terminal only, the copy goes to the terminal as OSC 52,
// nothing reaches the session, and the screen comes back as it was.
func TestOverlayOnScreen(t *testing.T) {
	a, term, _ := overlayClient(24, 80)
	var toSession []byte
	a.sendData = func(p []byte) { toSession = append(toSession, p...) }
	feedSession(a, term, "line one\r\nline two\r\n$ ")
	now := time.Now()
	a.gotCode(fetchedCode{code: []byte(testCode)}, now)
	if a.ov == nil || a.ov.kind != overlayCode {
		t.Fatal("no code overlay")
	}
	term.write(a.repaintBytes())
	if !strings.Contains(strings.Join(term.rows(), "\n"), testCode) {
		t.Fatalf("code not on screen:\n%s", strings.Join(term.rows(), "\n"))
	}
	// Output keeps flowing and the overlay is drawn again over it.
	a.output([]byte("\r\nmore output\r\n"))
	feedSession(a, term, "")
	if !strings.Contains(strings.Join(term.rows(), "\n"), testCode) {
		t.Fatalf("code gone after output:\n%s", strings.Join(term.rows(), "\n"))
	}
	// A resize redraws it at the new size.
	a.resize(12, 50)
	term.resize(50, 12)
	term.write(a.repaintBytes())
	if !strings.Contains(strings.Join(term.rows(), "\n"), testCode) {
		t.Fatalf("code gone after a resize:\n%s", strings.Join(term.rows(), "\n"))
	}
	// y copies (OSC 52 to the person's terminal) and keeps it shown.
	var out strings.Builder
	a.term = &out
	a.input([]byte("y"), now)
	if a.ov == nil || a.ov.copied == "" {
		t.Fatal("y closed the overlay or did not copy")
	}
	a.redraw(now)
	if !strings.Contains(out.String(), string(osc52([]byte(testCode)))) {
		t.Fatalf("no OSC 52 copy written: %q", out.String())
	}
	if a.copyOut != nil {
		t.Error("the copy sequence is kept after it was written")
	}
	a.term = term
	// Any key closes it; the screen is the session's again.
	a.input([]byte("q"), now)
	if a.ov != nil {
		t.Fatal("q did not close the overlay")
	}
	if !a.repaint {
		t.Fatal("closing does not repaint")
	}
	term.write(a.repaintBytes())
	if s := strings.Join(term.rows(), "\n"); strings.Contains(s, testCode) || strings.Contains(s, "reattach code") {
		t.Fatalf("the overlay is still on screen after it closed:\n%s", s)
	}
	if len(toSession) != 0 {
		t.Fatalf("keys reached the session while the overlay was shown: %q", toSession)
	}
	// The code is not kept in memory by the client after it closed.
	if a.copyOut != nil {
		t.Error("copy buffer kept")
	}
}

// TestOverlayTimeout closes the code overlay after codeOverlayFor.
func TestOverlayTimeout(t *testing.T) {
	a, _, _ := overlayClient(24, 80)
	now := time.Now()
	a.gotCode(fetchedCode{code: []byte(testCode)}, now)
	a.tickOverlay(now.Add(codeOverlayFor - time.Second))
	if a.ov == nil {
		t.Fatal("closed too early")
	}
	if !strings.Contains(stripCSI(a.overlayDraw()), "closes in") {
		t.Error("no countdown in the draw")
	}
	a.tickOverlay(now.Add(codeOverlayFor))
	if a.ov != nil {
		t.Fatal("not closed after its time")
	}
}

// TestOverlayRequestFlow answers attach requests from the overlay: a
// request raised before the code is allowed with y (the code is copied
// and stays on screen), refused with n, and closes when the broker no
// longer lists it; a request is not shown twice.
func TestOverlayRequestFlow(t *testing.T) {
	a, _, answers := overlayClient(24, 80)
	now := time.Now()
	r := proto.AttachRequest{ID: 5, PID: 4242, Exe: "/usr/bin/cotty", TTY: "pts/9", Kind: proto.AttachKindCode,
		Deadline: now.Add(time.Minute).UTC().Format(time.RFC3339)}
	a.showRequest(r, now)
	if a.ov == nil || a.ov.kind != overlayRequest {
		t.Fatal("no request overlay")
	}
	a.gotCode(fetchedCode{req: 5, code: []byte(testCode)}, now)
	// A ^] c code fetched meanwhile does not hide the request.
	a.gotCode(fetchedCode{code: []byte("OTHER-CODE0")}, now)
	if a.ov.kind != overlayRequest {
		t.Fatal("the code overlay replaced a request")
	}
	a.input([]byte("y"), now.Add(requestArm/2))
	if len(*answers) != 0 {
		t.Fatalf("answered before the request was armed: %v", *answers)
	}
	a.input([]byte("y"), now.Add(time.Second))
	if len(*answers) != 1 || (*answers)[0] != "5 yes" {
		t.Fatalf("answers %v", *answers)
	}
	if a.ov == nil || a.ov.kind != overlayCode || string(a.ov.code) != testCode || a.copyOut == nil {
		t.Fatalf("after y: overlay %+v, copy %q", a.ov, a.copyOut)
	}
	a.input([]byte("x"), now.Add(time.Second))
	// The broker still lists request 5 for a moment: not shown again.
	a.status.PendingAttach = []proto.AttachRequest{r}
	a.requestGone()
	if a.ov != nil {
		t.Fatal("an answered request was shown again")
	}
	// A new request, refused with Esc.
	r2 := proto.AttachRequest{ID: 6, PID: 4243, Exe: "/usr/bin/cotty", TTY: "pts/10",
		Deadline: now.Add(time.Minute).UTC().Format(time.RFC3339)}
	a.status.PendingAttach = []proto.AttachRequest{r2}
	a.requestGone()
	if a.ov == nil || a.ov.req.ID != 6 {
		t.Fatal("a pending request the client was not told about is not shown")
	}
	a.input([]byte("\x1b"), now.Add(2*time.Second))
	if len(*answers) != 2 || (*answers)[1] != "6 no" || a.ov != nil {
		t.Fatalf("answers %v, overlay %v", *answers, a.ov)
	}
	// A third request answered elsewhere closes when the broker drops it.
	r3 := proto.AttachRequest{ID: 7, Deadline: now.Add(time.Minute).UTC().Format(time.RFC3339)}
	a.showRequest(r3, now)
	a.status.PendingAttach = []proto.AttachRequest{r3}
	a.requestGone()
	a.status.PendingAttach = nil
	a.requestGone()
	if a.ov != nil {
		t.Fatal("a request the broker no longer lists is still shown")
	}
}
