package peer

import (
	"strconv"
	"strings"

	"github.com/openbasalt/cotty/internal/session"
)

// The sessions an agent under `cotty agent` may use (its binding) travel
// in the argv of the init stage, pid 1 of the agent's pid namespace:
//
//	cotty __cotty-confine-init --cotty-sessions=work,build --cotty-label=claude
//
// The launcher (`cotty agent`, outside every namespace) writes that argv
// when it starts the init stage. The broker reads it from
// /proc/INIT/cmdline after verifyLaunch has checked that pid 1 is the
// trusted cotty binary running the init stage. The agent cannot change
// it: the init stage is not dumpable from its first instructions, the
// agent holds no capability in that user namespace and seccomp refuses
// ptrace, process_vm_writev and new user namespaces, so no process of
// the agent can write the init stage's memory. An environment variable
// would not do: the agent sets its own environment.

// Init stage arguments that carry the binding and the label.
const (
	bindSessionsArg = "--cotty-sessions="
	bindLabelArg    = "--cotty-label="
	// AllSessions in a binding: every session shared with agents, except
	// those whose terminal hosts an agent (`cotty agent --all-sessions`).
	AllSessions = "*"
)

// Binding is what `cotty agent` allowed an agent to reach.
type Binding struct {
	// Known is true when the peer runs in a confinement the trusted cotty
	// binary built and its init stage carried a binding. Without it the
	// broker has nothing the agent could not forge.
	Known bool `json:"known"`
	// All: --all-sessions.
	All bool `json:"all,omitempty"`
	// Sessions are the session names given with --session.
	Sessions []string `json:"sessions,omitempty"`
}

// Allows reports whether the binding lets the agent use the session.
func (b Binding) Allows(name string) bool {
	if !b.Known {
		return false
	}
	if b.All {
		return true
	}
	for _, s := range b.Sessions {
		if s == name {
			return true
		}
	}
	return false
}

// String renders the binding for messages ("work, build", "all shared
// sessions", "none").
func (b Binding) String() string {
	switch {
	case !b.Known:
		return "unknown"
	case b.All:
		return "all shared sessions"
	case len(b.Sessions) == 0:
		return "none"
	}
	return strings.Join(b.Sessions, ", ")
}

// InitArgs are the init stage arguments for a binding and a label (the
// agent command's base name). Names that are not valid session names are
// dropped (they could not name a session anyway).
func InitArgs(sessions []string, all bool, label string) []string {
	var names []string
	if all {
		names = []string{AllSessions}
	} else {
		for _, s := range sessions {
			if session.ValidName(s) {
				names = append(names, s)
			}
		}
	}
	return []string{bindSessionsArg + strings.Join(names, ","), bindLabelArg + cleanLabel(label)}
}

// ParseInitArgs reads the binding and the label from the init stage's
// argv (argv[0] is the binary, argv[1] the stage name). An init stage
// without a binding argument (a cotty older than the binding, or one
// started by hand) yields a known, empty binding: the agent reaches no
// session, which is the default anyway.
func ParseInitArgs(argv []string) (Binding, string) {
	b := Binding{Known: true}
	label := ""
	if len(argv) < 2 {
		return b, label
	}
	for _, a := range argv[2:] {
		switch {
		case strings.HasPrefix(a, bindSessionsArg):
			for _, s := range strings.Split(strings.TrimPrefix(a, bindSessionsArg), ",") {
				switch {
				case s == AllSessions:
					b.All = true
				case session.ValidName(s):
					b.Sessions = append(b.Sessions, s)
				}
			}
		case strings.HasPrefix(a, bindLabelArg):
			label = cleanLabel(strings.TrimPrefix(a, bindLabelArg))
		}
	}
	return b, label
}

// cleanLabel keeps a label short and printable: letters, digits, '.',
// '_' and '-', at most 16 characters ("agent" when nothing is left).
func cleanLabel(s string) string {
	var out []byte
	for i := 0; i < len(s) && len(out) < 16; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "agent"
	}
	return string(out)
}

// AgentID identifies an agent connection for the person: which agent it
// is, what `cotty agent` bound it to, and where it runs.
type AgentID struct {
	// Label names the agent on the status line ("claude 4242").
	Label string `json:"label"`
	// Binding is the agent's binding (Known only for confined agents).
	Binding Binding `json:"binding"`
	// InitPID and InitStart identify the init stage of a confined agent
	// (pid as the broker sees it, start time in clock ticks); 0 for an
	// unconfined peer.
	InitPID   int    `json:"init_pid,omitempty"`
	InitStart uint64 `json:"init_start,omitempty"`
	// Ancestors are the pids of the peer's ancestors as the broker sees
	// them (from its parent up), used to tell whether the agent runs in
	// a given session.
	Ancestors []int `json:"-"`
}

// WeakLabel names a peer that is not confined by the process that
// started it (the agent CLI that runs `cotty mcp`, by its own choice of
// name) and its pid.
func WeakLabel(in Info) string {
	if len(in.Chain) > 0 {
		pid, name, _ := strings.Cut(in.Chain[0], " ")
		return cleanLabel(name) + " " + pid
	}
	return cleanLabel(in.Comm) + " " + strconv.Itoa(in.PID)
}
