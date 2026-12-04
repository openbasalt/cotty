// Package tui is cotty's session manager (`cotty`, `cotty tui`): the
// list of sessions, what in them waits for the person, and the actions
// on them, drawn for terminals from 40 columns up and driven by plain
// letter keys (phone keyboards send Escape and Ctrl combinations poorly).
//
// This package is the pure part: the model, its layout and the key
// handling. It talks to no broker and no terminal; cmd/cotty/cmd_tui.go
// feeds it the sessions' info and runs the actions it returns, through
// the same code paths as `cotty attach`, `cotty new`, `cotty share` and
// `cotty kill`.
package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

// Session is one row of the list.
type Session struct {
	Name string
	// Info is the broker's last info result; nil until one arrived, or
	// when the broker refused this process (Note says why).
	Info *proto.Info
	Note string
	// Person: the broker classified this process as a person (it gets the
	// person's view and the person's actions).
	Person bool
}

// Need is one thing in a session that waits for the person.
type Need struct {
	Short string // a few words for a row
	Long  string // a sentence for the detail pane
	Rank  int    // lower is more urgent
}

// Needs lists what waits for the person in s, most urgent first.
func Needs(s Session) []Need {
	if s.Info == nil || s.Info.Attention == nil {
		return nil
	}
	at := s.Info.Attention
	var out []Need
	if p := at.SecretPrompt; p != nil {
		lock, colour := "LOCK", "green lock: a system program"
		if p.Trust != proto.TrustSystem {
			colour = "amber lock: not a system program, check it"
		}
		by := ""
		if p.AgentStarted {
			by = ", started by an agent"
		}
		name := p.Name
		if name == "" {
			name = "?"
		}
		out = append(out, Need{Short: lock + " " + name, Rank: 0,
			Long: fmt.Sprintf("secret prompt: %s (%s)%s", name, colour, by)})
	}
	if at.AttachRequests > 0 {
		out = append(out, Need{Short: "attach request", Rank: 1,
			Long: "a person asks to attach: approve or deny it in the attached client (^] a, ^] x)"})
	}
	if at.Confirmation {
		out = append(out, Need{Short: "confirm line", Rank: 2,
			Long: "an agent line waits for your answer: attach and press ^] y or ^] n"})
	}
	if at.KeyboardRequest {
		out = append(out, Need{Short: "wants keyboard", Rank: 3,
			Long: "an agent asks for the keyboard: attach to give it (^] k) or answer it"})
	}
	return out
}

// Sort orders sessions: those that need the person first (most urgent
// need first), then by name, numbers in numeric order.
func Sort(rows []Session) {
	sort.SliceStable(rows, func(i, j int) bool {
		ni, nj := Needs(rows[i]), Needs(rows[j])
		ri, rj := 99, 99
		if len(ni) > 0 {
			ri = ni[0].Rank
		}
		if len(nj) > 0 {
			rj = nj[0].Rank
		}
		if ri != rj {
			return ri < rj
		}
		return lessName(rows[i].Name, rows[j].Name)
	})
}

func lessName(a, b string) bool {
	x, ex := strconv.Atoi(a)
	y, ey := strconv.Atoi(b)
	switch {
	case ex == nil && ey == nil:
		return x < y
	case ex == nil:
		return true
	case ey == nil:
		return false
	}
	return a < b
}

// Mode is what the screen shows.
type Mode int

const (
	ModeList    Mode = iota
	ModeHelp         // the key list
	ModeNewName      // new session: the name field
	ModeNewOpts      // new session: the options
	ModeConfirm      // a yes or no question (end a session)
)

// NewOptions are the choices of the new session form.
type NewOptions struct {
	Name            string
	Shared          bool
	Confirm         bool // policy confirm (else auto)
	RequireConfined bool
	Detached        bool // start without attaching (shows the code)
}

// Model is the session manager's state.
type Model struct {
	Rows   []Session
	sel    string // name of the selected row
	Width  int
	Height int
	Mode   Mode
	// Limited: this process is not a person for the brokers (it runs in
	// a cotty session's terminal, or no broker classified it as one): it
	// shows what that role may see and offers no person action.
	Limited    bool
	LimitedWhy string
	// Message is the last result or error, shown above the keys.
	Message string
	Now     time.Time
	NoColor bool

	// The new session form.
	New NewOptions
	// The confirm question and the name field.
	Question string
	Input    []rune
	pending  Action
	// AgentCmd is the agent command last shown (g), for the detail pane.
	AgentCmd string
}

// SetRows replaces the list, keeping the selection on the same session
// when it is still there, else on the row that took its place.
func (m *Model) SetRows(rows []Session) {
	idx := m.Selected()
	Sort(rows)
	m.Rows = rows
	for _, r := range rows {
		if r.Name == m.sel {
			return
		}
	}
	switch {
	case len(rows) == 0:
		m.sel = ""
	case idx >= len(rows):
		m.sel = rows[len(rows)-1].Name
	case idx < 0:
		m.sel = rows[0].Name
	default:
		m.sel = rows[idx].Name
	}
}

// Selected returns the index of the selected row, -1 when none.
func (m *Model) Selected() int {
	for i, r := range m.Rows {
		if r.Name == m.sel {
			return i
		}
	}
	if len(m.Rows) > 0 {
		return 0
	}
	return -1
}

// Current returns the selected session.
func (m *Model) Current() (Session, bool) {
	i := m.Selected()
	if i < 0 {
		return Session{}, false
	}
	return m.Rows[i], true
}

// Select moves the selection to the named session.
func (m *Model) Select(name string) { m.sel = name }

func (m *Model) move(d int) {
	if len(m.Rows) == 0 {
		return
	}
	i := min(max(m.Selected()+d, 0), len(m.Rows)-1)
	m.sel = m.Rows[i].Name
}

// person reports whether the person's actions are offered for s.
func (m *Model) person(s Session) bool { return !m.Limited && s.Person }

// AttentionCount is how many sessions need the person.
func (m *Model) AttentionCount() int {
	n := 0
	for _, r := range m.Rows {
		if len(Needs(r)) > 0 {
			n++
		}
	}
	return n
}

// age renders how long ago t was, in a few characters.
func age(created string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, created)
	if err != nil {
		return "?"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// agentsText says who is connected and who is bound but idle.
func agentsText(i *proto.Info) string {
	if i.IdleAgents > 0 {
		return fmt.Sprintf("%d+%di", i.Agents, i.IdleAgents)
	}
	return strconv.Itoa(i.Agents)
}

// assurance renders the level, with the reason when weak.
func assurance(i *proto.Info, long bool) string {
	switch {
	case i.Assurance == "":
		return "?"
	case long && i.AssuranceReason != "":
		return i.Assurance + " (" + i.AssuranceReason + ")"
	}
	return i.Assurance
}

// AgentCommand is the command that starts an agent bound to the session.
func AgentCommand(name string) string {
	return "cotty agent --session " + name + " -- "
}

// clean drops control characters from text that came from a broker
// (program and session names), so nothing it holds can steer the
// person's terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
