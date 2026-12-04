package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/openbasalt/cotty/internal/proto"
)

// Widths at which the list changes layout.
const (
	WideWidth   = 100 // one row per session, every column
	MediumWidth = 60  // one row per session, short columns
	// Below MediumWidth each session takes two rows.
)

type style int

const (
	stPlain style = iota
	stHeader
	stSel
	stAttn
	stGreen
	stAmber
	stDim
)

type line struct {
	text  string
	style style
}

// Plain renders the screen as text, Height lines of at most Width
// columns (tests and the lab's screen dumps).
func (m *Model) Plain() []string {
	ls := m.layout()
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.text
	}
	return out
}

// Render renders the screen with colours, one string per row.
func (m *Model) Render() []string {
	ls := m.layout()
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = m.paint(l)
	}
	return out
}

func (m *Model) paint(l line) string {
	t := l.text
	switch l.style {
	case stSel:
		// Padded so the whole row shows selected.
		return "\x1b[7m" + t + strings.Repeat(" ", max(0, m.Width-ansi.StringWidth(t))) + "\x1b[0m"
	case stHeader, stAttn:
		return "\x1b[1m" + t + "\x1b[0m"
	case stGreen, stAmber, stDim:
		if m.NoColor {
			return t
		}
		c := map[style]string{stGreen: "32", stAmber: "33", stDim: "2"}[l.style]
		return "\x1b[" + c + "m" + t + "\x1b[0m"
	}
	return t
}

// fit cuts text to the width, marking a cut with ">" as the status line
// does.
func (m *Model) fit(s string) string {
	s = clean(s)
	if ansi.StringWidth(s) <= m.Width {
		return s
	}
	return ansi.Truncate(s, m.Width, ">")
}

// wrap breaks text into lines of the width at spaces; indent is put in
// front of continuation lines.
func (m *Model) wrap(s, indent string) []string {
	s = clean(s)
	w := max(m.Width, 1)
	var out []string
	cur := ""
	for _, word := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = word
		case ansi.StringWidth(cur)+1+ansi.StringWidth(word) <= w:
			cur += " " + word
		default:
			out = append(out, cur)
			cur = indent + word
		}
		for ansi.StringWidth(cur) > w {
			out = append(out, ansi.Truncate(cur, w, ""))
			cur = indent + ansi.TruncateLeft(cur, w, "")
		}
	}
	if cur != "" || len(out) == 0 {
		out = append(out, cur)
	}
	return out
}

// keyItems joins "key label" items into lines of the width, breaking
// between items.
func (m *Model) keyItems(items []string) []string {
	var out []string
	cur := ""
	for _, it := range items {
		switch {
		case cur == "":
			cur = it
		case ansi.StringWidth(cur)+2+ansi.StringWidth(it) <= m.Width:
			cur += "  " + it
		default:
			out = append(out, cur)
			cur = it
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func (m *Model) keysForMode() []string {
	switch m.Mode {
	case ModeHelp:
		return []string{"any key: back to the list"}
	case ModeNewName:
		return []string{"Enter next", "Backspace on empty: cancel"}
	case ModeNewOpts:
		return []string{"y or Enter: start", "c cancel"}
	case ModeConfirm:
		return []string{"y yes", "n no"}
	}
	if m.Limited {
		return []string{"g agent cmd", "j/k move", "r refresh", "? help", "q quit"}
	}
	return []string{"a attach", "n new", "e end", "s share", "c code", "g agent cmd", "j/k move", "r refresh", "? help", "q quit"}
}

// header is the title line.
func (m *Model) header() string {
	n := len(m.Rows)
	t := fmt.Sprintf("cotty sessions: %d", n)
	if a := m.AttentionCount(); a > 0 {
		t += fmt.Sprintf(", %d need you", a)
	}
	return t
}

// layout builds the screen: header, the body for the mode, the message
// and the keys, Height lines of at most Width columns.
func (m *Model) layout() []line {
	if m.Now.IsZero() {
		m.Now = time.Now()
	}
	w, h := max(m.Width, 10), max(m.Height, 3)
	m.Width, m.Height = w, h
	top := []line{{m.fit(m.header()), stHeader}}
	if m.Limited {
		for _, l := range m.wrap("read only: "+m.LimitedWhy, "  ") {
			top = append(top, line{l, stAmber})
		}
	}
	var bottom []line
	if m.Message != "" {
		for _, l := range m.wrap(m.Message, "  ") {
			bottom = append(bottom, line{l, stAttn})
		}
	}
	for _, l := range m.keyItems(m.keysForMode()) {
		bottom = append(bottom, line{m.fit(l), stDim})
	}
	// Header and keys first; the message gives way on a tiny screen.
	for len(top)+len(bottom) > h-1 && len(bottom) > 1 {
		bottom = bottom[1:]
	}
	avail := max(h-len(top)-len(bottom), 0)
	var body []line
	switch m.Mode {
	case ModeHelp:
		body = m.helpBody()
	case ModeNewName, ModeNewOpts:
		body = m.newBody()
	case ModeConfirm:
		body = m.askBody()
	default:
		body = m.listBody(avail)
	}
	if len(body) > avail {
		body = body[:avail]
	}
	out := append(top, body...)
	for len(out)+len(bottom) < h {
		out = append(out, line{})
	}
	out = append(out, bottom...)
	if len(out) > h {
		out = out[:h]
	}
	for i := range out {
		out[i].text = m.fit(out[i].text)
	}
	return out
}

func (m *Model) helpBody() []line {
	var out []line
	for _, t := range []string{
		"Keys (plain letters work on every keyboard):",
		"j or Down, k or Up, 1 to 9: select a session",
		"a or Enter: attach to it; ^] d in the session detaches back here",
		"n: new session (name, shared with agents, policy, confined agents only)",
		"e: end the session (asks first; with a person attached, its reattach code)",
		"s: share the session with agents, or hide it (asks for its reattach code)",
		"c: where to find the reattach code",
		"g: the command that starts an agent bound to the session",
		"r: look for sessions again",
		"q: quit",
		"A ! marks a session that needs you: a lit secret prompt, a person asking to attach, an agent line " +
			"waiting for your answer, an agent asking for the keyboard. They are listed first.",
		"AGENTS: connected agents, and +Ni for agents started with cotty agent --session that are not connected now.",
	} {
		for _, l := range m.wrap(t, "  ") {
			out = append(out, line{l, stPlain})
		}
	}
	return out
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (m *Model) newBody() []line {
	if m.Mode == ModeNewName {
		out := []line{{"New session", stHeader}, {"name: " + string(m.Input) + "_", stPlain}}
		for _, l := range m.wrap("Letters, digits, . _ -. Empty takes the next free number.", "") {
			out = append(out, line{l, stDim})
		}
		return out
	}
	name := m.New.Name
	if name == "" {
		name = "(next free number)"
	}
	pol := "auto: agents run what they type"
	if m.New.Confirm {
		pol = "confirm: you approve each agent line"
	}
	det := "no: attach now"
	if m.New.Detached {
		det = "yes: start it and show its reattach code"
	}
	out := []line{{"New session " + name, stHeader}}
	for _, t := range []string{
		"a  shared with agents: " + yesNo(m.New.Shared),
		"p  policy: " + pol,
		"r  confined agents only: " + yesNo(m.New.RequireConfined),
		"d  start detached: " + det,
	} {
		for _, l := range m.wrap(t, "   ") {
			out = append(out, line{l, stPlain})
		}
	}
	return out
}

func (m *Model) askBody() []line {
	var out []line
	for _, l := range m.wrap(m.Question, "") {
		out = append(out, line{l, stHeader})
	}
	return out
}

// listBody is the list and the selected session's details, fitted to n
// lines: the details give way to the list down to three sessions.
func (m *Model) listBody(n int) []line {
	if len(m.Rows) == 0 {
		out := []line{{"", stPlain}}
		msg := "No sessions. n starts one."
		if m.Limited {
			msg = "No session to show."
		}
		for _, l := range m.wrap(msg, "") {
			out = append(out, line{l, stPlain})
		}
		return out
	}
	var head []line
	if m.Width >= MediumWidth {
		head = append(head, line{m.columnHeader(), stDim})
	}
	per := 1
	if m.Width < MediumWidth {
		per = 2
	}
	detail := m.detail()
	if len(detail) > 0 {
		detail = append([]line{{strings.Repeat("-", min(m.Width, 40)), stDim}}, detail...)
	}
	rowsWant := len(m.Rows) * per
	listMin := min(rowsWant, 3*per)
	room := n - len(head)
	keep := min(len(detail), max(room-listMin, 0))
	detail = detail[:keep]
	listRoom := max(room-len(detail), 0)
	// Scroll so the selection is visible.
	visible := max(listRoom/per, 1)
	sel := m.Selected()
	first := 0
	if sel >= visible {
		first = sel - visible + 1
	}
	var list []line
	for i := first; i < len(m.Rows) && len(list)+per <= max(listRoom, per); i++ {
		list = append(list, m.row(m.Rows[i], i == sel)...)
	}
	out := append(head, list...)
	return append(out, detail...)
}

// columnHeader names the columns of the one row layouts.
func (m *Model) columnHeader() string {
	if m.Width >= WideWidth {
		return fmt.Sprintf("    %-16s %-5s %-9s %-7s %-7s %-6s %-7s %-*s %s",
			"NAME", "AGE", "SIZE", "PEOPLE", "AGENTS", "SHARED", "POLICY", m.assurWidth(), "ASSURANCE", "NEEDS YOU")
	}
	return fmt.Sprintf("    %-12s %-4s %-2s %-5s %-3s %-4s %-8s %s", "NAME", "AGE", "P", "AGENT", "SH", "POL", "ASSUR", "NEEDS YOU")
}

// assurWidth is the ASSURANCE column of the wide layout: the reason of a
// weak level fits when the terminal has the room, the needs keep 20.
func (m *Model) assurWidth() int {
	return min(max(m.Width-68-20, 10), 48)
}

// row renders one session: one line at medium and wide widths, two below.
func (m *Model) row(s Session, selected bool) []line {
	needs := Needs(s)
	mark := "  "
	if len(needs) > 0 {
		mark = "! "
	}
	cursor := "  "
	if selected {
		cursor = "> "
	}
	var shorts []string
	for _, n := range needs {
		shorts = append(shorts, n.Short)
	}
	need := strings.Join(shorts, ", ")
	st := stPlain
	switch {
	case selected:
		st = stSel
	case len(needs) > 0:
		st = stAttn
	}
	name := clean(s.Name)
	i := s.Info
	if i == nil {
		note := "no details"
		if s.Note != "" {
			note = "no details: " + s.Note
		}
		switch {
		case m.Width < MediumWidth:
			return []line{{cursor + mark + name, st}, {"    " + note, stDim}}
		case m.Width >= WideWidth:
			return []line{{fmt.Sprintf("%s%s%-16s %s", cursor, mark, ansi.Truncate(name, 16, ">"), note), st}}
		}
		return []line{{fmt.Sprintf("%s%s%-12s %s", cursor, mark, ansi.Truncate(name, 12, ">"), note), st}}
	}
	pol := i.Policy
	shared := yesNo(i.Shared)
	if i.Shared && i.RequireConfined {
		shared = "conf"
	}
	switch {
	case m.Width >= WideWidth:
		aw := m.assurWidth()
		return []line{{fmt.Sprintf("%s%s%-16s %-5s %-9s %-7d %-7s %-6s %-7s %-*s %s", cursor, mark,
			ansi.Truncate(name, 16, ">"), age(i.Created, m.Now), fmt.Sprintf("%dx%d", i.Cols, i.Rows),
			i.Persons, agentsText(i), shared, pol, aw, ansi.Truncate(assurance(i, true), aw, ">"), need), st}}
	case m.Width >= MediumWidth:
		if len(pol) > 4 {
			pol = pol[:4]
		}
		return []line{{fmt.Sprintf("%s%s%-12s %-4s %-2d %-5s %-3s %-4s %-8s %s", cursor, mark,
			ansi.Truncate(name, 12, ">"), age(i.Created, m.Now), i.Persons, agentsText(i), shared, pol,
			ansi.Truncate(assurance(i, false), 8, ">"), need), st}}
	}
	l1 := fmt.Sprintf("%s%s%-14s %4s p%d a%s", cursor, mark, ansi.Truncate(name, 14, ">"), age(i.Created, m.Now),
		i.Persons, agentsText(i))
	share := "hidden"
	if i.Shared {
		share = "shared"
	}
	l2 := fmt.Sprintf("    %s %s %s", share, pol, assurance(i, false))
	if need != "" {
		l2 = "    ! " + need
	}
	st2 := stDim
	if len(needs) > 0 && !selected {
		st2 = stAttn
	}
	if selected {
		st2 = stSel
	}
	return []line{{l1, st}, {l2, st2}}
}

// detail is the selected session's full description.
func (m *Model) detail() []line {
	s, ok := m.Current()
	if !ok {
		return nil
	}
	var out []line
	add := func(t string, st style) {
		for _, l := range m.wrap(t, "  ") {
			out = append(out, line{l, st})
		}
	}
	i := s.Info
	if i == nil {
		t := s.Name + ": no details"
		if s.Note != "" {
			t += ": " + s.Note
		}
		add(t, stPlain)
	} else {
		created := i.Created
		if t, err := time.Parse(time.RFC3339, i.Created); err == nil {
			created = t.Local().Format("2006-01-02 15:04")
		}
		add(fmt.Sprintf("%s: %dx%d, started %s (%s)", s.Name, i.Cols, i.Rows, created, age(i.Created, m.Now)), stHeader)
		agents := fmt.Sprintf("agents connected: %d", i.Agents)
		if i.IdleAgents > 0 {
			agents += fmt.Sprintf(", bound and idle: %d", i.IdleAgents)
		}
		add(fmt.Sprintf("attached: %d, %s", i.Persons, agents), stPlain)
		share := "hidden from agents"
		if i.Shared {
			share = "shared with agents"
			if i.RequireConfined {
				share += " (confined only)"
			}
		}
		add(share+", policy "+i.Policy, stPlain)
		lvl := stPlain
		if i.Assurance == proto.AssuranceWeak || i.Assurance == proto.AssuranceInsecure {
			lvl = stAmber
		}
		add("assurance "+assurance(i, true), lvl)
		if i.HostsAgent {
			add("its terminal runs an agent: hidden from agents meanwhile", stAmber)
		}
		for _, n := range Needs(s) {
			st := stAttn
			if i.Attention != nil && i.Attention.SecretPrompt != nil && n.Rank == 0 {
				st = stGreen
				if i.Attention.SecretPrompt.Trust != proto.TrustSystem {
					st = stAmber
				}
			}
			add("! "+n.Long, st)
		}
	}
	if m.AgentCmd != "" && m.AgentCmd == AgentCommand(s.Name) {
		add("agent: "+m.AgentCmd+"<agent cli>", stPlain)
	}
	return out
}
