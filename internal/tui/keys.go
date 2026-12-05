package tui

import (
	"unicode"
	"unicode/utf8"

	"github.com/openbasalt/cotty/internal/session"
)

// Key is one decoded key: a printable rune, or a named key.
type Key struct {
	Rune rune
	Name string // up, down, left, right, home, end, enter, backspace, esc, tab, ctrl-c, ctrl-d, ctrl-l
}

// Decode splits terminal input into keys. Unknown escape sequences are
// dropped whole; a lone Esc (or Esc before a key that does not start a
// sequence) is the esc key.
func Decode(p []byte) []Key {
	var out []Key
	for i := 0; i < len(p); {
		c := p[i]
		switch {
		case c == 0x1b:
			if i+1 < len(p) && (p[i+1] == '[' || p[i+1] == 'O') {
				j := i + 2
				for j < len(p) && p[j] >= 0x20 && p[j] <= 0x3f {
					j++
				}
				if j >= len(p) {
					return out // an incomplete sequence: dropped
				}
				switch p[j] {
				case 'A':
					out = append(out, Key{Name: "up"})
				case 'B':
					out = append(out, Key{Name: "down"})
				case 'C':
					out = append(out, Key{Name: "right"})
				case 'D':
					out = append(out, Key{Name: "left"})
				case 'H':
					out = append(out, Key{Name: "home"})
				case 'F':
					out = append(out, Key{Name: "end"})
				}
				i = j + 1
				continue
			}
			out = append(out, Key{Name: "esc"})
			i++
		case c == '\r' || c == '\n':
			out = append(out, Key{Name: "enter"})
			if c == '\r' && i+1 < len(p) && p[i+1] == '\n' {
				i++
			}
			i++
		case c == 0x7f || c == 0x08:
			out = append(out, Key{Name: "backspace"})
			i++
		case c == 0x03:
			out = append(out, Key{Name: "ctrl-c"})
			i++
		case c == 0x04:
			out = append(out, Key{Name: "ctrl-d"})
			i++
		case c == 0x09:
			out = append(out, Key{Name: "tab"})
			i++
		case c == 0x0c:
			out = append(out, Key{Name: "ctrl-l"})
			i++
		case c < 0x20:
			i++
		default:
			r, n := utf8.DecodeRune(p[i:])
			if r != utf8.RuneError && unicode.IsPrint(r) {
				out = append(out, Key{Rune: r})
			}
			i += n
		}
	}
	return out
}

// ActionKind is what the caller has to do after a key.
type ActionKind int

const (
	ActNone ActionKind = iota
	ActQuit
	ActRefresh
	ActAttach
	ActNew
	ActEnd
	ActShare
	ActAgentCmd
)

// Action is a request from the model to its caller.
type Action struct {
	Kind ActionKind
	Name string
	On   bool // ActShare: share (true) or hide
	New  NewOptions
	Text string
}

// Key handles one key and returns what the caller must do.
func (m *Model) Key(k Key) Action {
	switch m.Mode {
	case ModeHelp:
		m.Mode = ModeList
		return Action{}
	case ModeNewName:
		return m.keyNewName(k)
	case ModeNewOpts:
		return m.keyNewOpts(k)
	case ModeConfirm:
		return m.keyConfirm(k)
	}
	return m.keyList(k)
}

func (m *Model) keyList(k Key) Action {
	s, ok := m.Current()
	switch {
	case k.Name == "down" || k.Rune == 'j':
		m.move(1)
	case k.Name == "up" || k.Rune == 'k':
		m.move(-1)
	case k.Name == "home":
		m.move(-len(m.Rows))
	case k.Name == "end":
		m.move(len(m.Rows))
	case k.Rune >= '1' && k.Rune <= '9':
		if i := int(k.Rune - '1'); i < len(m.Rows) {
			m.sel = m.Rows[i].Name
		}
	case k.Name == "enter" || k.Rune == 'a':
		switch {
		case !ok:
			m.Message = "no session to attach to: n starts one"
		case !m.person(s):
			m.Message = "attach needs a terminal of yours outside every cotty session and outside cotty agent"
		default:
			return Action{Kind: ActAttach, Name: s.Name}
		}
	case k.Rune == 'n':
		if m.Limited {
			m.Message = "a new session needs a terminal of yours outside every cotty session"
			break
		}
		m.New = NewOptions{}
		m.Mode = ModeNewName
		clear(m.Input)
		m.Input = m.Input[:0]
		m.Message = ""
	case k.Rune == 'e':
		switch {
		case !ok:
		case !m.person(s):
			m.Message = "ending a session needs a terminal of yours outside every cotty session"
		default:
			m.Mode = ModeConfirm
			m.Question = "End session " + s.Name + "? Its shell gets a hangup signal and its screen is lost."
			m.pending = Action{Kind: ActEnd, Name: s.Name}
		}
	case k.Rune == 's':
		switch {
		case !ok || s.Info == nil:
		case !m.person(s):
			m.Message = "sharing needs a terminal of yours outside every cotty session"
		default:
			return Action{Kind: ActShare, Name: s.Name, On: !s.Info.Shared}
		}
	case k.Rune == 'c':
		if ok {
			// The broker gives the code only to the client that detaches
			// and to an attached client: the manager never holds one.
			m.Message = "the reattach code of " + s.Name + " is shown when you detach (also from here) and with ^] c " +
				"in an attached client (y there copies it); attaching while a person is attached asks that client to " +
				"let you in; with nobody attached, e ends the session without it"
		}
	case k.Rune == 'g':
		if ok {
			m.AgentCmd = AgentCommand(s.Name)
			return Action{Kind: ActAgentCmd, Name: s.Name, Text: m.AgentCmd}
		}
	case k.Rune == 'r' || k.Name == "ctrl-l":
		return Action{Kind: ActRefresh}
	case k.Rune == '?' || k.Rune == 'h':
		m.Mode = ModeHelp
	case k.Rune == 'q' || k.Name == "ctrl-c" || k.Name == "ctrl-d":
		return Action{Kind: ActQuit}
	}
	return Action{}
}

// cancelKey reports whether k leaves a form (Backspace is handled by the
// text fields: there it cancels only on an empty field).
func cancelKey(k Key) bool {
	return k.Name == "esc" || k.Name == "ctrl-c" || k.Name == "ctrl-d"
}

func (m *Model) back(msg string) Action {
	m.Mode = ModeList
	m.Message = msg
	clear(m.Input)
	m.Input = m.Input[:0]
	return Action{}
}

// editInput applies a key to the name field; it reports true when the
// field was empty and the key was Backspace (the phone keyboard's way
// out).
func (m *Model) editInput(k Key, limit int) (leave bool) {
	switch {
	case k.Name == "backspace":
		if len(m.Input) == 0 {
			return true
		}
		m.Input[len(m.Input)-1] = 0
		m.Input = m.Input[:len(m.Input)-1]
	case k.Rune != 0 && len(m.Input) < limit:
		m.Input = append(m.Input, k.Rune)
	}
	return false
}

func (m *Model) keyNewName(k Key) Action {
	switch {
	case cancelKey(k):
		return m.back("")
	case k.Name == "enter":
		name := string(m.Input)
		if name != "" && !session.ValidName(name) {
			m.Message = "invalid name: letters, digits, . _ -, not starting with . or -, up to 32"
			return Action{}
		}
		for _, r := range m.Rows {
			if r.Name == name {
				m.Message = "a session named " + name + " exists: a attaches to it"
				return Action{}
			}
		}
		m.New.Name = name
		m.Mode = ModeNewOpts
		m.Message = ""
	default:
		if m.editInput(k, 32) {
			return m.back("")
		}
	}
	return Action{}
}

func (m *Model) keyNewOpts(k Key) Action {
	switch {
	case cancelKey(k) || k.Name == "backspace" || k.Rune == 'c' || k.Rune == 'n' || k.Rune == 'q':
		return m.back("")
	case k.Rune == 'a':
		m.New.Shared = !m.New.Shared
	case k.Rune == 'p':
		m.New.Confirm = !m.New.Confirm
	case k.Rune == 'r':
		m.New.RequireConfined = !m.New.RequireConfined
	case k.Rune == 'd':
		m.New.Detached = !m.New.Detached
	case k.Name == "enter" || k.Rune == 'y':
		m.Mode = ModeList
		return Action{Kind: ActNew, New: m.New}
	}
	return Action{}
}

func (m *Model) keyConfirm(k Key) Action {
	switch {
	case k.Rune == 'y':
		a := m.pending
		m.pending = Action{}
		m.Mode = ModeList
		return a
	case k.Rune == 'n' || k.Rune == 'q' || k.Name == "backspace" || cancelKey(k):
		m.pending = Action{}
		return m.back("")
	}
	return Action{}
}
