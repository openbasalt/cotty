package attach

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

// The overlay is a small box the attach client draws over the session
// screen in the person's own terminal, for two things that must stay on
// screen until the person acts:
//
//   - the reattach code (^] c): readable, selectable with the mouse, and
//     copied to the clipboard with y or Enter;
//   - an attach request from another terminal: y allows it, n, Esc or
//     Enter refuses it (the default is no).
//
// It is never written into the session: the broker never sees it, so it
// is not in the screen model, the scrollback or anything an agent reads.
// The client draws it after every output chunk and status draw while it
// is shown, so a program cannot paint over it for long, and repaints the
// whole screen from its own copy of the session (localEmu) when it goes.

// overlayKind tells what an overlay shows.
type overlayKind int

const (
	overlayCode    overlayKind = iota // the reattach code (^] c)
	overlayRequest                    // an attach request to answer
)

// overlayAction is what a key does to an overlay.
type overlayAction int

const (
	ovNone    overlayAction = iota // nothing (the key is swallowed)
	ovDismiss                      // close the overlay
	ovCopy                         // copy the code to the clipboard, keep the overlay
	ovAllow                        // allow the attach request (and copy the code, kind "code")
	ovDeny                         // refuse the attach request
)

// Overlay timings.
const (
	// codeOverlayFor is how long the reattach code stays without a key.
	codeOverlayFor = 60 * time.Second
	// requestArm is how long after a request appears its keys are
	// ignored: a person typing in the session at that moment must not
	// answer it by accident (a "y" in "yes").
	requestArm = 700 * time.Millisecond
	// requestOverlayFor bounds a request overlay whose deadline cannot be
	// read.
	requestOverlayFor = 60 * time.Second
)

// overlay is the state of one overlay. It holds the reattach code while
// it is shown; wipe clears it.
type overlay struct {
	kind    overlayKind
	session string
	code    []byte // the reattach code (code overlay; request of kind "code" once fetched)
	req     proto.AttachRequest
	shownAt time.Time
	until   time.Time
	// copied is the line shown after a copy (what the clipboard support
	// of the person's terminal is believed to be).
	copied string
	// clip describes the clipboard support of the person's terminal.
	clip clipSupport
	// listed: the broker's status listed the request (it closes when a
	// later status no longer does).
	listed bool
}

// newCodeOverlay shows the reattach code.
func newCodeOverlay(session string, code []byte, clip clipSupport, now time.Time) *overlay {
	return &overlay{kind: overlayCode, session: session, code: code, shownAt: now,
		until: now.Add(codeOverlayFor), clip: clip}
}

// newRequestOverlay shows an attach request. Its countdown ends at the
// request's deadline (at most requestOverlayFor from now).
func newRequestOverlay(session string, r proto.AttachRequest, clip clipSupport, now time.Time) *overlay {
	o := &overlay{kind: overlayRequest, session: session, req: r, shownAt: now, clip: clip}
	o.until = requestUntil(r, now)
	return o
}

func requestUntil(r proto.AttachRequest, now time.Time) time.Time {
	until := now.Add(requestOverlayFor)
	if t, err := time.Parse(time.RFC3339, r.Deadline); err == nil && t.Before(until) && t.After(now) {
		until = t
	}
	return until
}

// update takes a newer description of the same request (its kind
// changes from "code" to "" when the requester proves the code).
func (o *overlay) update(r proto.AttachRequest, now time.Time) {
	if o.kind != overlayRequest || r.ID != o.req.ID {
		return
	}
	o.req = r
	o.until = requestUntil(r, now)
}

// wipe clears the code held by the overlay.
func (o *overlay) wipe() {
	if o == nil {
		return
	}
	clear(o.code)
	o.code = nil
}

// expired reports whether the overlay's time is over.
func (o *overlay) expired(now time.Time) bool { return !now.Before(o.until) }

// key decides what one read of the person's input does. Every byte of it
// goes to the overlay (none reaches the session while it is shown).
//
//   - code overlay: y, Y or Enter copy the code (the overlay stays, with
//     a line about the copy); any other key closes it.
//   - request overlay: keys are ignored for requestArm after it appears;
//     then y or Y allows, n, N, Esc or Enter refuses, anything else is
//     ignored. A read that holds an escape sequence (an arrow key, a
//     bracketed paste) is not an answer.
func (o *overlay) key(p []byte, now time.Time) overlayAction {
	if len(p) == 0 {
		return ovNone
	}
	switch o.kind {
	case overlayCode:
		if len(p) == 1 && (p[0] == 'y' || p[0] == 'Y' || p[0] == '\r' || p[0] == '\n') && o.copied == "" {
			return ovCopy
		}
		return ovDismiss
	case overlayRequest:
		if now.Sub(o.shownAt) < requestArm {
			return ovNone
		}
		if len(p) != 1 {
			// A sequence (ESC [ ...), a paste, or several keys at once:
			// never an answer.
			return ovNone
		}
		switch p[0] {
		case 'y', 'Y':
			return ovAllow
		case 'n', 'N', 0x1b, '\r', '\n':
			return ovDeny
		}
	}
	return ovNone
}

// codeText is the reattach code as shown (already grouped XXXXX-XXXXX by
// the broker; an older broker's code is shown as it comes).
func (o *overlay) codeText() string { return printable(string(o.code)) }

// lines renders the overlay's text, most important first: the box keeps
// the first lines when the terminal is too short for all of them.
func (o *overlay) lines(now time.Time) (title string, body []string) {
	left := int(o.until.Sub(now).Round(time.Second) / time.Second)
	if left < 0 {
		left = 0
	}
	secs := strconv.Itoa(left) + " s"
	switch o.kind {
	case overlayCode:
		title = "cotty: reattach code, session " + printable(o.session)
		body = append(body, "", "   "+o.codeText(), "")
		if o.copied != "" {
			body = append(body, o.copied)
		} else {
			body = append(body, "y or Enter: copy it to the clipboard")
		}
		body = append(body,
			"In the other terminal: cotty attach "+printable(o.session),
			"Any other key closes this (closes in "+secs+")")
		return title, body
	}
	r := o.req
	title = "cotty: attach request, session " + printable(o.session)
	who := printable(r.TTY)
	if who == "" {
		who = "no terminal"
	}
	who += ", pid " + itoa(r.PID) + ", " + printable(baseName(r.Exe)) + parents(r.Chain)
	body = append(body, "Another terminal of yours wants to attach:", "  "+who)
	switch r.Kind {
	case proto.AttachKindCode:
		body = append(body, "y: allow it, and copy the code to the clipboard")
		if len(o.code) > 0 {
			body = append(body, "   (it asks for the code: "+o.codeText()+")")
		} else {
			body = append(body, "   (it then asks for the code; paste it there)")
		}
	case proto.AttachKindApproval:
		body = append(body, "y: allow it (no code needed: cotty-guard vouches for the session)")
	default:
		body = append(body, "y: allow it (it already entered the code)")
	}
	body = append(body, "n, Esc or Enter: refuse (no answer in "+secs+": refused)",
		"Allow only an attach you just started yourself.")
	return title, body
}

// render draws the overlay for a terminal of rows x cols (the status line
// in the last row stays as it is): a box centred over the session rows,
// each row erased in the box's columns first. The text is printable only
// (names from the broker are cleaned), so the draw holds nothing but
// cursor moves, SGR and text.
func (o *overlay) render(rows, cols int, now time.Time) string {
	avail := rows - 1 // the session rows
	if avail < 1 || cols < 4 {
		return ""
	}
	title, lines := o.lines(now)
	inner := cells(title)
	for _, l := range lines {
		inner = max(inner, cells(l))
	}
	inner = min(inner, overlayMaxText)
	width := min(inner+4, cols)
	textW := width - 4
	if textW < 1 {
		textW = max(width-2, 1)
	}
	var body []string
	for i, l := range lines {
		if o.kind == overlayCode && i == 1 {
			// The code line is never wrapped (it is cut at worst).
			body = append(body, l)
			continue
		}
		body = append(body, wrapText(l, textW)...)
	}
	height := len(body) + 2
	if height > avail {
		// Short terminal: blank lines go first.
		var kept []string
		for _, l := range body {
			if strings.TrimSpace(l) != "" {
				kept = append(kept, l)
			}
		}
		body = kept
		height = len(body) + 2
	}
	if height > avail {
		// Keep the top border, the first lines (the code comes first) and
		// the bottom border while there is room for them.
		keep := max(avail-2, 0)
		if avail < 3 {
			keep = avail
		}
		if keep < len(body) {
			body = body[:keep]
		}
		height = min(len(body)+2, avail)
	}
	top := (avail-height)/2 + 1
	left := (cols-width)/2 + 1
	var b strings.Builder
	at := func(row int) {
		b.WriteString("\x1b[" + strconv.Itoa(row) + ";" + strconv.Itoa(left) + "H")
	}
	pad := func(s string, n int) string {
		s = truncate(s, n)
		return s + strings.Repeat(" ", max(n-cells(s), 0))
	}
	row := top
	if height == len(body) {
		// No room for borders: the lines alone.
		for _, l := range body {
			at(row)
			b.WriteString(sgrOverlay + pad(" "+l, width) + "\x1b[0m")
			row++
		}
		return b.String()
	}
	border := func(label string) string {
		if label == "" {
			return "+" + strings.Repeat("-", max(width-2, 0)) + "+"
		}
		label = truncate(" "+label+" ", max(width-4, 0))
		return "+-" + label + strings.Repeat("-", max(width-3-cells(label), 0)) + "+"
	}
	at(row)
	b.WriteString(sgrOverlayEdge + border(title) + "\x1b[0m")
	row++
	for _, l := range body {
		at(row)
		sgr := sgrOverlay
		if o.kind == overlayCode && len(o.code) > 0 && strings.TrimSpace(l) == o.codeText() {
			sgr = sgrOverlayCode
		}
		b.WriteString(sgrOverlayEdge + "|" + sgrOverlay + " " + sgr + pad(l, textW) + sgrOverlay + " " + sgrOverlayEdge + "|" + "\x1b[0m")
		row++
	}
	if row-top < height {
		at(row)
		b.WriteString(sgrOverlayEdge + border("") + "\x1b[0m")
	}
	return b.String()
}

// overlayMaxText is the widest text line of the box; longer lines wrap.
const overlayMaxText = 66

// wrapText breaks s into lines of at most n cells at spaces (a word
// longer than n is cut). Indentation at the start is kept on the first
// line only.
func wrapText(s string, n int) []string {
	if n < 1 || cells(s) <= n {
		return []string{s}
	}
	var out []string
	words := strings.Split(s, " ")
	cur := ""
	for _, w := range words {
		switch {
		case cur == "":
			cur = w
		case cells(cur)+1+cells(w) <= n:
			cur += " " + w
		default:
			out = append(out, cur)
			cur = "  " + w
		}
		for cells(cur) > n {
			out = append(out, truncate(cur, n))
			cur = ""
		}
	}
	if strings.TrimSpace(cur) != "" {
		out = append(out, cur)
	}
	return out
}

// Overlay colours (SGR). The code line is bold, so it stands out without
// colour too.
const (
	sgrOverlay     = "\x1b[0;38;5;255;48;5;24m"
	sgrOverlayEdge = "\x1b[0;1;38;5;255;48;5;24m"
	sgrOverlayCode = "\x1b[0;1;38;5;226;48;5;24m"
)

// clipSupport is what the attach client believes about the person's
// terminal and OSC 52 (clipboard writes).
type clipSupport struct {
	known bool   // the terminal is known
	ok    bool   // ... and supports OSC 52 writes
	name  string // the terminal (or "tmux") as found in the environment
	hint  string // extra advice
}

// detectClipboard reads the environment of the attach client (the
// person's terminal session) to tell whether OSC 52 is expected to reach
// the clipboard. Terminals do not answer whether they honour it, so this
// is a belief, and the overlay says so.
func detectClipboard(getenv func(string) string) clipSupport {
	term := getenv("TERM")
	prog := getenv("TERM_PROGRAM")
	var c clipSupport
	switch {
	case getenv("KITTY_WINDOW_ID") != "" || term == "xterm-kitty":
		c = clipSupport{known: true, ok: true, name: "kitty"}
	case prog == "WezTerm" || getenv("WEZTERM_PANE") != "":
		c = clipSupport{known: true, ok: true, name: "WezTerm"}
	case prog == "ghostty" || term == "xterm-ghostty":
		c = clipSupport{known: true, ok: true, name: "Ghostty"}
	case strings.HasPrefix(term, "foot"):
		c = clipSupport{known: true, ok: true, name: "foot"}
	case term == "alacritty" || getenv("ALACRITTY_WINDOW_ID") != "":
		c = clipSupport{known: true, ok: true, name: "Alacritty"}
	case prog == "iTerm.app":
		c = clipSupport{known: true, ok: true, name: "iTerm2", hint: "allow clipboard access in its settings"}
	case getenv("WT_SESSION") != "":
		c = clipSupport{known: true, ok: true, name: "Windows Terminal"}
	case getenv("VTE_VERSION") != "":
		c = clipSupport{known: true, ok: false, name: "a VTE terminal (GNOME Terminal, Ptyxis, Tilix)"}
	case getenv("KONSOLE_VERSION") != "":
		c = clipSupport{name: "Konsole"}
	default:
		c = clipSupport{name: "this terminal"}
	}
	if getenv("TMUX") != "" {
		// tmux takes the sequence and passes it on only with set-clipboard.
		c.hint = "inside tmux it needs `set -g set-clipboard on`"
		c.ok, c.known = false, false
	}
	if getenv("SSH_TTY") != "" && c.hint == "" {
		c.hint = "over ssh it reaches the clipboard of the terminal you use locally"
	}
	return c
}

// copiedLine is the line the overlay shows after a copy.
func (c clipSupport) copiedLine() string {
	var s string
	switch {
	case c.known && c.ok:
		s = "Copied (OSC 52; " + c.name + " supports it)"
	case c.known:
		s = "Sent with OSC 52, which " + c.name + " does not support: select the code with the mouse"
	default:
		s = "Sent with OSC 52; whether " + c.name + " supports it is unknown: if pasting gives nothing, select the code with the mouse"
	}
	if c.hint != "" {
		s += "; " + c.hint
	}
	return s
}

// osc52 is the sequence that puts text on the clipboard of the person's
// terminal. The client writes it to its own terminal output, never into
// the session.
func osc52(text []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(text)
	return []byte("\x1b]52;c;" + enc + "\x07")
}

// fetchCode asks the broker for the current reattach code, for the code
// overlay (req 0) or for the attach request req.
func (a *client) fetchCode(req int64) {
	if a.cl == nil {
		return // no broker (tests)
	}
	go func() {
		var r struct {
			Code string `json:"code"`
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.cl.Call(ctx, "code", nil, &r); err != nil {
			a.msgs <- "code: " + err.Error()
			return
		}
		a.codes <- fetchedCode{req: req, code: []byte(r.Code)}
	}()
}

// gotCode shows a fetched code: in the code overlay, or in the request
// overlay it was fetched for. An attach request on screen is never
// replaced by the code overlay (the request is the one to answer).
func (a *client) gotCode(fc fetchedCode, now time.Time) {
	switch {
	case fc.req == 0 && (a.ov == nil || a.ov.kind == overlayCode):
		a.ov.wipe()
		a.ov = newCodeOverlay(a.session, fc.code, a.clip, now)
		a.repaint = true
	case fc.req != 0 && a.ov != nil && a.ov.kind == overlayRequest && a.ov.req.ID == fc.req:
		clear(a.ov.code)
		a.ov.code = fc.code
	default:
		clear(fc.code)
	}
}

// showRequest shows an attach request in the overlay (or updates the one
// shown). A request already on screen stays until answered; the next one
// comes after it (requestGone).
func (a *client) showRequest(r proto.AttachRequest, now time.Time) {
	if a.closedReq[r.ID] {
		return
	}
	if a.ov != nil && a.ov.kind == overlayRequest {
		if a.ov.req.ID == r.ID {
			a.ov.update(r, now)
		}
		return
	}
	a.ov.wipe()
	a.ov = newRequestOverlay(a.session, r, a.clip, now)
	a.repaint = true
	if r.Kind == proto.AttachKindCode {
		a.fetchCode(r.ID)
	}
}

// requestGone follows the broker's list of attach requests: the request
// on screen closes once the broker no longer lists it (answered in
// another client, timed out, its requester gone), and a request nobody
// was shown yet (this client attached after it was raised) is shown.
func (a *client) requestGone() {
	pending := map[int64]bool{}
	for _, r := range a.status.PendingAttach {
		pending[r.ID] = true
	}
	if a.ov != nil && a.ov.kind == overlayRequest {
		if pending[a.ov.req.ID] {
			a.ov.listed = true
		} else if a.ov.listed {
			a.closeOverlay()
		}
	}
	if a.ov == nil {
		if r, ok := oldestRequest(unclosed(a.status.PendingAttach, a.closedReq)); ok {
			a.showRequest(r, time.Now())
			if a.ov != nil {
				a.ov.listed = true
			}
		}
	}
}

// unclosed drops the requests this client already closed.
func unclosed(reqs []proto.AttachRequest, closed map[int64]bool) []proto.AttachRequest {
	var out []proto.AttachRequest
	for _, r := range reqs {
		if !closed[r.ID] {
			out = append(out, r)
		}
	}
	return out
}

// closeOverlay removes the overlay; the screen is repainted from the
// client's copy of the session.
func (a *client) closeOverlay() {
	if a.ov == nil {
		return
	}
	if a.ov.kind == overlayRequest {
		if a.closedReq == nil {
			a.closedReq = map[int64]bool{}
		}
		if len(a.closedReq) > 256 {
			clear(a.closedReq)
		}
		a.closedReq[a.ov.req.ID] = true
	}
	a.ov.wipe()
	a.ov = nil
	a.repaint = true
}

// copyCode queues the OSC 52 copy of code for the person's terminal.
func (a *client) copyCode(code []byte) {
	clear(a.copyOut)
	a.copyOut = osc52(code)
}

// overlayKey applies one read of input to the overlay.
func (a *client) overlayKey(p []byte, now time.Time) {
	o := a.ov
	switch o.key(p, now) {
	case ovDismiss:
		a.closeOverlay()
	case ovCopy:
		a.copyCode(o.code)
		o.copied = a.clip.copiedLine()
		o.until = now.Add(codeOverlayFor)
	case ovAllow:
		id, kind := o.req.ID, o.req.Kind
		a.answerRequest(id, true)
		if kind == proto.AttachKindCode && len(o.code) > 0 {
			// The other terminal asks for the code: it goes to the
			// clipboard, and stays on screen for typing by hand.
			code := append([]byte(nil), o.code...)
			a.closeOverlay()
			a.copyCode(code)
			a.ov = newCodeOverlay(a.session, code, a.clip, now)
			a.ov.copied = "Allowed. " + a.clip.copiedLine()
			return
		}
		a.closeOverlay()
		a.note("attach allowed", 4*time.Second)
	case ovDeny:
		a.answerRequest(o.req.ID, false)
		a.closeOverlay()
		a.note("attach refused", 4*time.Second)
	}
}

// answerRequest sends the person's answer to attach request id.
func (a *client) answerRequest(id int64, accept bool) {
	if a.answer != nil {
		a.answer(id, accept)
		return
	}
	a.call("approve", map[string]any{"request": id, "accept": accept}, "")
}

// tickOverlay closes the overlay when its time is over (the broker
// refuses an unanswered request by itself).
func (a *client) tickOverlay(now time.Time) {
	if a.ov != nil && a.ov.expired(now) {
		a.closeOverlay()
	}
}
