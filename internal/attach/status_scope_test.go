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

// Private mode and the agent scope at once: every segment shows, the
// history warning of private mode and the scope's own text.
func TestStatusLinePrivateWithScope(t *testing.T) {
	now := time.Now()
	ui := uiState{session: "w", now: now}
	st := proto.Status{State: proto.State{Private: true, Shared: true, Agents: 2, Assurance: proto.AssuranceConfined}, HostsAgent: true}
	line := renderStatus(statusSegments(st, ui), 200)
	for _, want := range []string{"PRIVATE: screen hidden, history not covered", "runs an agent: hidden from agents"} {
		if !strings.Contains(line, want) {
			t.Errorf("private while hosting: %q missing in %q", want, line)
		}
	}
	st = proto.Status{State: proto.State{Private: true, Shared: true, Agents: 2, Assurance: proto.AssuranceConfined},
		HistoryCovered: true, KeyPending: "C-x", AgentText: "make", AgentActiveAt: now.UTC().Format(time.RFC3339Nano), AgentLabel: "claude 4242"}
	line = renderStatus(statusSegments(st, ui), 200)
	for _, want := range []string{" PRIVATE ", "C-x pending (^C)", "agent claude 4242> make"} {
		if !strings.Contains(line, want) {
			t.Errorf("private with a pending key: %q missing in %q", want, line)
		}
	}
	if strings.Contains(line, "not covered") {
		t.Errorf("covered history warned about: %q", line)
	}
}

// Agents bound to the session but not connected count, marked idle; the
// short form keeps the assurance only, as before.
func TestStatusLineIdleAgents(t *testing.T) {
	st := proto.Status{IdleAgents: 1}
	st.Agents, st.Shared, st.Assurance = 1, true, proto.AssuranceConfined
	line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 200)
	if !strings.Contains(line, " agents:2 (1 idle) confined ") {
		t.Errorf("one connected, one idle: %q", line)
	}
	st.Agents = 0
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 200); !strings.Contains(line, " agents:1 (1 idle) confined ") {
		t.Errorf("one idle: %q", line)
	}
	st.IdleAgents = 0
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 200); !strings.Contains(line, " agents:0 confined ") || strings.Contains(line, "idle") {
		t.Errorf("none: %q", line)
	}
	// Not shared: bound agents cannot reach it, the segment says so.
	st.IdleAgents, st.Shared = 2, false
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 200); !strings.Contains(line, " not shared ") || strings.Contains(line, "idle") {
		t.Errorf("not shared: %q", line)
	}
	// Narrow: the right segment shortens to the assurance alone.
	st.Shared, st.Agents = true, 1
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: time.Now()}), 24); cells(stripSGR(line)) != 24 || !strings.Contains(line, "confined") {
		t.Errorf("narrow: %q", line)
	}
	// One connected agent typed while another is bound and idle: the
	// line names the one that typed.
	now := time.Now()
	st = proto.Status{AgentText: "make", AgentActiveAt: now.UTC().Format(time.RFC3339Nano), AgentLabel: "claude 4242", IdleAgents: 1}
	st.Agents, st.Shared, st.Assurance = 1, true, proto.AssuranceConfined
	if line := renderStatus(statusSegments(st, uiState{session: "w", now: now}), 200); !strings.Contains(line, " agent claude 4242> make") {
		t.Errorf("typing agent not named with an idle one bound: %q", line)
	}
}
