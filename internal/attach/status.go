package attach

import (
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/x/ansi"

	"github.com/openbasalt/cotty/internal/proto"
)

// Status line colours (SGR).
const (
	sgrBar     = "\x1b[0;38;5;252;48;5;236m"
	sgrGreen   = "\x1b[0;1;30;42m"
	sgrAmber   = "\x1b[0;1;30;48;5;214m"
	sgrPrivate = "\x1b[0;1;97;45m"
	sgrHeld    = "\x1b[0;1;30;46m"
	sgrAlert   = "\x1b[0;1;97;41m"
	sgrAsk     = "\x1b[0;1;30;43m"
	sgrDim     = "\x1b[0;38;5;245;48;5;236m"
	// sgrRoot marks a foreground job that runs as root (issue #21), and
	// sgrRootBar is the rest of the line meanwhile: the whole line turns
	// red, and the word ROOT says it without colour.
	sgrRoot    = "\x1b[0;1;4;97;41m"
	sgrRootBar = "\x1b[0;97;41m"
)

// segment is one piece of the status line.
type segment struct {
	sgr  string
	text string
	// short is a shorter form of text, used before the segment is dropped
	// or cut when the line does not fit ("" when there is none).
	short string
	prio  int
	// keep orders the prioHigh segments when they are dropped: the lowest
	// goes first.
	keep int
	// name marks the session name, which keeps its room first.
	name bool
	// right marks the last segment (agents and assurance), drawn right
	// aligned.
	right bool
}

// Segment priorities: when the line is wider than the terminal, the
// lowest priority gives way first (fitSegments), and the segments of
// prioMust (the session name and the alerts) are only ever shortened and
// cut, never dropped while there is a cell for them.
const (
	prioMust = iota
	prioHigh
	prioLow
)

// uiState is what the attach client adds to the broker's status.
type uiState struct {
	session  string
	prefix   bool      // the hotkey prefix was typed
	message  string    // transient note (help, code, errors)
	msgUntil time.Time // when the note disappears
	now      time.Time
}

// statusSegments builds the status line from the broker's status. It is
// drawn by cotty in the last row, which the session cannot write to (see
// filter), so a program cannot fake the lock.
func statusSegments(st proto.Status, ui uiState) []segment {
	var segs []segment
	add := func(prio int, sgr, text, short string) {
		segs = append(segs, segment{sgr: sgr, text: text, short: short, prio: prio})
	}
	// note adds a prioHigh segment that is dropped after those of a lower
	// keep.
	note := func(keep int, sgr, text, short string) {
		segs = append(segs, segment{sgr: sgr, text: text, short: short, prio: prioHigh, keep: keep})
	}
	// The oldest attach request comes first, as one bounded segment, so
	// many requests (or long names) cannot push it, or the lock, out of
	// the line; it is the one ^] a and ^] x act on.
	if r, ok := oldestRequest(st.PendingAttach); ok {
		more := ""
		if n := len(st.PendingAttach) - 1; n > 0 {
			more = " +" + itoa(n) + " more"
		}
		add(prioMust, sgrAlert, " attach request: pid "+itoa(r.PID)+" "+clip(baseName(r.Exe), 24)+" "+clip(r.TTY, 16)+
			parents(r.Chain)+" (^] a allow, ^] x deny)"+more+" ",
			" attach request (^] a / ^] x)"+more+" ")
	}
	root := st.Foreground != nil && st.Foreground.Root
	bar := sgrBar
	if root {
		bar = sgrRootBar
	}
	segs = append(segs, segment{sgr: bar, text: " cotty:" + clip(ui.session, 24) + " ",
		short: " cotty:" + clip(ui.session, 12) + " ", prio: prioMust, name: true})
	if root {
		// What is typed now runs as root: said in words (monochrome
		// terminals) and by the colour of the whole line.
		name := clip(st.Foreground.Name, 24)
		if name == "" {
			name = "?"
		}
		add(prioMust, sgrRoot, " # ROOT: "+name+" ", " # ROOT ")
	}
	if st.SecretInput == proto.SecretActive && st.SecretProgram != nil {
		p := st.SecretProgram
		name := clip(p.Name, 24)
		if name == "" {
			name = "?"
		}
		note := ""
		forParent := ""
		if p.Parent != "" {
			forParent = ", for " + clip(p.Parent, 24)
		}
		switch {
		case p.Exception:
			note = " (exception" + forParent + ")"
		case p.Outside:
			note = " (outside the session" + forParent + ")"
		}
		if p.AgentStarted {
			note += " (started by agent)"
		}
		// The short form keeps what the person must not miss: a program
		// that is not a system one, and one the agent started.
		short := ""
		if p.AgentStarted {
			short = " (started by agent)"
		}
		// The name stays whole in the short form too (up to 24 cells): it
		// is what tells a fake prompt from a real one (`LOCK sleep |
		// python3`, matrix row u-fake-lock-pipeline).
		if p.Trust == proto.TrustSystem {
			add(prioMust, sgrGreen, " LOCK "+name+note+" ", " LOCK "+name+short+" ")
		} else {
			add(prioMust, sgrAmber, " LOCK "+name+" (not a system program)"+note+" ",
				" LOCK "+name+" (not a system program)"+short+" ")
		}
	}
	if st.Private {
		if st.HistoryCovered {
			add(prioMust, sgrPrivate, " PRIVATE ", "")
		} else {
			// Only cotty's shell integration, in the session's own shell,
			// keeps private command lines out of a history.
			add(prioMust, sgrPrivate, " PRIVATE: screen hidden, history not covered ", " PRIVATE: history not covered ")
		}
	}
	if st.PendingConfirmation != nil {
		pc := st.PendingConfirmation
		// No short form: the person approves what the line shows, so the
		// line is only ever cut, never left out.
		if pc.Mismatch {
			// The line on screen does not end with what the agent sent:
			// show the agent's own text and advise to deny.
			add(prioMust, sgrAlert, " agent typed: "+printable(pc.Typed)+" but the line shows: "+printable(pc.Line)+" (^] n) ", "")
		} else {
			add(prioMust, sgrAsk, " agent wants to run: "+printable(pc.Line)+" (^] y / ^] n) ", "")
		}
	}
	if st.Keyboard == proto.KeyboardHeld {
		note(3, sgrHeld, " KEYBOARD: you ", "")
	}
	if st.AgentRequestsKeyboard {
		// Shown while the person holds the keyboard too: that is exactly
		// when the agent needs it.
		note(5, sgrAsk, " agent asks for the keyboard (^] k gives it) ", " agent asks for the keyboard ")
	}
	// Weak agents, by why they are weak (proto.Weak*): an agent that
	// cotty agent started can be weak too, and the person must not be told
	// it was not.
	unconfined := st.WeakAgents - st.WeakUntrustedBinary - st.WeakNoLandlock
	if unconfined > 0 {
		add(prioMust, sgrAlert, " "+plural(unconfined, "unconfined agent")+" (not started with cotty agent) ",
			" "+plural(unconfined, "unconfined agent")+" ")
	}
	if st.WeakUntrustedBinary > 0 {
		add(prioMust, sgrAlert, " "+plural(st.WeakUntrustedBinary, "agent")+" from an untrusted cotty binary ",
			" "+plural(st.WeakUntrustedBinary, "weak agent")+" ")
	}
	if st.WeakNoLandlock > 0 {
		add(prioMust, sgrAlert, " "+plural(st.WeakNoLandlock, "agent")+" without Landlock ",
			" "+plural(st.WeakNoLandlock, "weak agent")+" ")
	}
	if st.RefusedAgents > 0 {
		note(2, sgrAsk, " refused "+plural(st.RefusedAgents, "unconfined agent")+" ", " refused "+itoa(st.RefusedAgents)+" ")
	}
	if st.KeyPending != "" {
		// The person's key waits for its next key at the shell prompt:
		// agents are refused until it is finished (an agent's first
		// character would complete it). Before the agent segments: it is
		// what blocks them.
		note(4, sgrAsk, " "+clip(st.KeyPending, 12)+" pending (^C) ", "")
	}
	if st.HostsAgent {
		add(prioLow, sgrDim, " runs an agent: hidden from agents ", " runs an agent ")
	}
	if st.AgentText != "" && st.AgentActiveAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, st.AgentActiveAt); err == nil && ui.now.Sub(t) < 4*time.Second {
			who := "agent"
			if st.Agents+st.IdleAgents > 1 && st.AgentLabel != "" {
				// Several agents (connected or bound): say which one typed.
				who = "agent " + clip(st.AgentLabel, 24)
			}
			// What the agent just typed is how the person follows it: kept
			// before the hosting note, shortened before it goes.
			note(1, sgrBar, " "+who+"> "+printable(st.AgentText)+" ", " "+who+"> "+clip(st.AgentText, 24)+" ")
		}
	}
	if ui.prefix {
		note(6, sgrAsk, " ^] ... k p y n a x s c d ? ", " ^] ? help ")
	}
	if ui.message != "" && ui.now.Before(ui.msgUntil) {
		// A note the person asked for (help, the reattach code) or an
		// error: kept like an alert.
		add(prioMust, sgrAsk, " "+ui.message+" ", "")
	}
	// Agents that may type: the connected ones and those bound to the
	// session whose MCP server is not connected yet or dropped its idle
	// connection (`agents:2 (1 idle)`). Weak agents count only while
	// connected (docs/broker.md, Status line and hotkeys).
	right := " agents:" + itoa(st.Agents+st.IdleAgents)
	if st.IdleAgents > 0 {
		right += " (" + itoa(st.IdleAgents) + " idle)"
	}
	if !st.Shared {
		right = " not shared"
	} else if st.RequireConfined {
		right += " confined-only"
	}
	segs = append(segs, segment{sgr: sgrDim, text: right + " " + st.Assurance + " ", short: " " + st.Assurance + " ",
		prio: prioHigh, right: true})
	return segs
}

// oldestRequest returns the pending attach request with the lowest ID
// (the broker numbers requests in order); the list's order is not
// meaningful.
func oldestRequest(reqs []proto.AttachRequest) (proto.AttachRequest, bool) {
	if len(reqs) == 0 {
		return proto.AttachRequest{}, false
	}
	o := reqs[0]
	for _, r := range reqs[1:] {
		if r.ID < o.ID {
			o = r
		}
	}
	return o, true
}

// renderStatus lays the segments out in exactly width terminal cells,
// the right segment (agents and assurance) right aligned. Widths are
// display cells (wide characters take two). When the segments do not fit
// (fitSegments), the lowest priority ones are shortened and then dropped,
// and the session name and the alerts are cut last.
func renderStatus(segs []segment, width int) string {
	if width <= 0 || len(segs) == 0 {
		return ""
	}
	segs = fitSegments(segs, width)
	var b strings.Builder
	used := 0
	var right *segment
	for i := range segs {
		if segs[i].right {
			right = &segs[i]
			continue
		}
		b.WriteString(segs[i].sgr)
		b.WriteString(segs[i].text)
		used += cells(segs[i].text)
	}
	pad := width - used
	if right != nil {
		pad -= cells(right.text)
	}
	fill := sgrBar
	for _, sg := range segs {
		if sg.sgr == sgrRoot {
			fill = sgrRootBar
		}
	}
	b.WriteString(fill)
	b.WriteString(strings.Repeat(" ", max(pad, 0)))
	if right != nil {
		b.WriteString(right.sgr)
		b.WriteString(right.text)
	}
	b.WriteString("\x1b[0m")
	return b.String()
}

// fitSegments returns the segments to draw in width cells, in their
// order, with their text made printable. Their widths add up to at most
// width. Until the line fits, segments give way in this order (within a
// step, the last segment first):
//
//  1. prioLow segments (runs an agent) take their short form, then are
//     dropped;
//  2. prioHigh segments, the right one (agents and assurance) included,
//     take their short form;
//  3. the right segment is dropped;
//  4. prioMust segments (the session name and the alerts) take their
//     short form;
//  5. the other prioHigh segments are dropped, by their keep: what the
//     agent typed first, then refused agents, the held keyboard, a
//     pending key, the agent's keyboard request and the hotkey help;
//  6. the session name keeps its room first and the alerts share the
//     rest, each cut to its share (a narrow alert keeps its whole text,
//     and what it does not use goes to the others); a share under two
//     cells is dropped.
func fitSegments(in []segment, width int) []segment {
	segs := make([]segment, len(in))
	for i, s := range in {
		s.text, s.short = printable(s.text), printable(s.short)
		segs[i] = s
	}
	gone := make([]bool, len(segs))
	total := func() int {
		n := 0
		for i, s := range segs {
			if !gone[i] {
				n += cells(s.text)
			}
		}
		return n
	}
	kept := func() []segment {
		var out []segment
		for i, s := range segs {
			if !gone[i] {
				out = append(out, s)
			}
		}
		return out
	}
	shorten := func(match func(segment) bool) {
		for i := len(segs) - 1; i >= 0 && total() > width; i-- {
			if !gone[i] && match(segs[i]) && segs[i].short != "" && cells(segs[i].short) < cells(segs[i].text) {
				segs[i].text = segs[i].short
			}
		}
	}
	drop := func(match func(segment) bool) {
		for i := len(segs) - 1; i >= 0 && total() > width; i-- {
			if !gone[i] && match(segs[i]) {
				gone[i] = true
			}
		}
	}
	// dropNotes drops prioHigh segments, the lowest keep first (the last
	// one among equals).
	dropNotes := func() {
		for total() > width {
			at := -1
			for i := len(segs) - 1; i >= 0; i-- {
				if !gone[i] && segs[i].prio == prioHigh && (at < 0 || segs[i].keep < segs[at].keep) {
					at = i
				}
			}
			if at < 0 {
				return
			}
			gone[at] = true
		}
	}
	low := func(s segment) bool { return s.prio == prioLow }
	high := func(s segment) bool { return s.prio == prioHigh }
	right := func(s segment) bool { return s.right }
	must := func(s segment) bool { return s.prio == prioMust }
	for _, step := range []func(){
		func() { shorten(low) }, func() { drop(low) }, func() { shorten(high) }, func() { drop(right) },
		func() { shorten(must) }, dropNotes,
	} {
		if total() <= width {
			return kept()
		}
		step()
	}
	if total() <= width {
		return kept()
	}
	// Only prioMust segments are left, and they are too wide.
	room := width
	var others []int
	for i := range segs {
		switch {
		case gone[i]:
		case segs[i].name:
			segs[i].text = truncate(segs[i].text, min(room, cells(segs[i].text)))
			room -= cells(segs[i].text)
		default:
			others = append(others, i)
		}
	}
	alloc := make(map[int]int, len(others))
	left := others
	for len(left) > 0 && room > 0 {
		share := room / len(left)
		var wide []int
		for _, i := range left {
			if w := cells(segs[i].text); w <= share {
				alloc[i] = w
				room -= w
			} else {
				wide = append(wide, i)
			}
		}
		if len(wide) == len(left) {
			// Every one is wider than its share: each gets the share, the
			// first ones a cell more until the room is used.
			extra := room - share*len(wide)
			for k, i := range wide {
				alloc[i] = share
				if k < extra {
					alloc[i]++
				}
			}
			break
		}
		left = wide
	}
	for _, i := range others {
		if alloc[i] < 2 {
			gone[i] = true
			continue
		}
		segs[i].text = truncate(segs[i].text, alloc[i])
	}
	return kept()
}

// cells is the display width of plain text (no escape sequences).
func cells(s string) int { return ansi.StringWidthWc(s) }

// truncate cuts s to at most n cells, marking the cut with '>'. A wide
// character that does not fit whole is dropped and the line padded, so
// the result is never wider than n.
func truncate(s string, n int) string {
	if cells(s) <= n {
		return s
	}
	if n <= 1 {
		t := ansi.TruncateWc(s, n, "")
		return t + strings.Repeat(" ", n-cells(t))
	}
	t := ansi.TruncateWc(s, n-1, "")
	return t + strings.Repeat(" ", n-1-cells(t)) + ">"
}

// clip bounds an untrusted name to n cells.
func clip(s string, n int) string { return truncate(printable(s), n) }

// printable drops control characters from text shown in the status line,
// so agent text cannot inject escape sequences into the person's terminal,
// and the characters that take no cell or reorder text (format characters
// such as bidi overrides and zero-width joiners, combining marks, line
// and paragraph separators, private use and invalid code points), so an
// untrusted name cannot make the line wider or narrower than measured.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffd ||
			unicode.In(r, unicode.Cc, unicode.Cf, unicode.Mn, unicode.Me, unicode.Zl, unicode.Zp,
				unicode.Co, unicode.Cs) {
			return -1
		}
		return r
	}, s)
}

// plural renders "1 thing" or "N things".
func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return itoa(n) + " " + what + "s"
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// parents names the first two processes above an attach requester
// ("via script < bash"): every attach runs cotty, so the parent tells an
// agent's `script -c 'cotty attach S'` from the person's own terminal
// (review A3). Chain entries are "pid name".
func parents(chain []string) string {
	var names []string
	for _, c := range chain {
		if len(names) == 2 {
			break
		}
		_, name, _ := strings.Cut(c, " ")
		if name == "" {
			name = "?"
		}
		names = append(names, clip(name, 16))
	}
	if len(names) == 0 {
		return ""
	}
	return " via " + strings.Join(names, " < ")
}
