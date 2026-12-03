package attach

import (
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

// With more than one agent attached, the status line names the agent
// that typed; with one it stays short.
func TestStatusLineNamesTypingAgent(t *testing.T) {
	now := time.Now()
	st := proto.Status{AgentText: "make test", AgentActiveAt: now.UTC().Format(time.RFC3339Nano), AgentLabel: "claude 4242"}
	st.Agents, st.Shared, st.Assurance = 1, true, proto.AssuranceConfined
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: now}), 200); !strings.Contains(line, " agent> make test") {
		t.Errorf("one agent: %q", line)
	}
	st.Agents = 2
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: now}), 200); !strings.Contains(line, " agent claude 4242> make test") {
		t.Errorf("two agents, no name: %q", line)
	}
	// A label cannot carry escape sequences onto the line.
	st.AgentLabel = "x\x1b[31mfake"
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: now}), 200); strings.Contains(line, "\x1b[31mfake") {
		t.Errorf("escape sequence from the label: %q", line)
	}
}

func TestStatusLineKeyPendingAndHost(t *testing.T) {
	st := proto.Status{KeyPending: "Esc", HostsAgent: true}
	st.Shared, st.Assurance = true, proto.AssuranceConfined
	line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 200)
	if !strings.Contains(line, "Esc pending (^C)") {
		t.Errorf("pending key not shown: %q", line)
	}
	if !strings.Contains(line, "runs an agent") {
		t.Errorf("hosting not shown: %q", line)
	}
}
