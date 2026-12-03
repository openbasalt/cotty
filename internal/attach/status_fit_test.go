package attach

import (
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

// ownerStatus is the status the owner saw when the status line wrapped:
// one agent that cotty agent started from a binary in the home directory.
func ownerStatus() proto.Status {
	return proto.Status{State: proto.State{Shared: true, Agents: 1, Assurance: proto.AssuranceWeak},
		WeakAgents: 1, WeakUntrustedBinary: 1}
}

// busyStatus has every kind of segment at once.
func busyStatus(now time.Time) proto.Status {
	return proto.Status{State: proto.State{Shared: true, Agents: 3, Assurance: proto.AssuranceWeak, Private: true,
		Keyboard: proto.KeyboardHeld, AgentRequestsKeyboard: true,
		SecretInput: proto.SecretActive, SecretProgram: &proto.Program{Name: "sudo", Trust: proto.TrustSystem}},
		PendingAttach: []proto.AttachRequest{{ID: 1, PID: 4242, Exe: "/usr/bin/cotty", TTY: "pts/7", Chain: []string{"4241 script", "4000 bash"}}},
		WeakAgents:    3, WeakUntrustedBinary: 1, WeakNoLandlock: 1, RefusedAgents: 2, KeyPending: "Esc", HostsAgent: true,
		AgentText: "make test", AgentActiveAt: now.UTC().Format(time.RFC3339Nano), AgentLabel: "claude 4242"}
}

// TestStatusFitsEveryWidth: the line is exactly as wide as the terminal
// at every width, never wider, so it can never wrap.
func TestStatusFitsEveryWidth(t *testing.T) {
	now := time.Now()
	for name, st := range map[string]proto.Status{"owner": ownerStatus(), "busy": busyStatus(now), "empty": {}} {
		ui := uiState{session: "trabalho", now: now}
		for w := 1; w <= 260; w++ {
			line := stripSGR(renderStatus(statusSegments(st, ui), w))
			if n := cells(line); n != w {
				t.Fatalf("%s, width %d: %d cells: %q", name, w, n, line)
			}
		}
	}
}

// TestStatusTruncationPriority: when the line does not fit, the session
// name and the alerts stay; the hosting note, the right segment, the
// keyboard notes and the agent's text go first.
func TestStatusTruncationPriority(t *testing.T) {
	now := time.Now()
	ui := uiState{session: "trabalho", now: now}
	st := busyStatus(now)
	full := stripSGR(renderStatus(statusSegments(st, ui), 600))
	for _, want := range []string{"attach request: pid 4242", "cotty:trabalho", "LOCK sudo", "PRIVATE: screen hidden",
		"1 unconfined agent (not started with cotty agent)", "1 agent from an untrusted cotty binary", "1 agent without Landlock",
		"KEYBOARD: you", "agent asks for the keyboard", "refused 2 unconfined agents", "Esc pending", "runs an agent",
		"agent claude 4242> make test", "agents:3 weak"} {
		if !strings.Contains(full, want) {
			t.Errorf("wide line misses %q: %q", want, full)
		}
	}
	for _, w := range []int{60, 80, 100, 120, 158} {
		line := stripSGR(renderStatus(statusSegments(st, ui), w))
		if !strings.Contains(line, "cotty:trabalho") {
			t.Errorf("width %d: session name lost: %q", w, line)
		}
		// Every alert keeps at least its first words.
		for _, want := range []string{"attach", "LOCK", "PRIV", "1 unc"} {
			if !strings.Contains(line, want) {
				t.Errorf("width %d: %q lost: %q", w, want, line)
			}
		}
		if strings.Contains(line, "runs an agent") {
			t.Errorf("width %d: the hosting note kept before the alerts: %q", w, line)
		}
	}
	// The integration tests' terminal (110 columns): a typing agent is
	// named next to the weak agents' alert, and an agent's keyboard
	// request next to the held keyboard.
	typing := proto.Status{State: proto.State{Shared: true, Agents: 2, Assurance: proto.AssuranceWeak}, WeakAgents: 2,
		AgentText: "echo second-agent", AgentActiveAt: now.UTC().Format(time.RFC3339Nano), AgentLabel: "cotty-it 4242"}
	if line := stripSGR(renderStatus(statusSegments(typing, uiState{session: "itb2dfa994", now: now}), 110)); !strings.Contains(line, "agent cotty-it 4242> echo") ||
		!strings.Contains(line, "2 unconfined agents") {
		t.Errorf("typing agent at 110: %q", line)
	}
	held := proto.Status{State: proto.State{Shared: true, Agents: 1, Assurance: proto.AssuranceWeak, Keyboard: proto.KeyboardHeld,
		AgentRequestsKeyboard: true}, WeakAgents: 1}
	if line := stripSGR(renderStatus(statusSegments(held, uiState{session: "itc3ecb8c6", now: now}), 110)); !strings.Contains(line, "agent asks for the keyboard") ||
		!strings.Contains(line, "KEYBOARD: you") || !strings.Contains(line, "1 unconfined agent") {
		t.Errorf("held keyboard at 110: %q", line)
	}
	lock := proto.Status{State: proto.State{Shared: true, Agents: 1, Assurance: proto.AssuranceWeak, SecretInput: proto.SecretActive,
		SecretProgram: &proto.Program{Name: "sleep | python3", Trust: proto.TrustOther, AgentStarted: true}}, WeakAgents: 1}
	if line := stripSGR(renderStatus(statusSegments(lock, uiState{session: "itce926751", now: now}), 110)); !strings.Contains(line, "not a system program") ||
		!strings.Contains(line, "started by agent") || !strings.Contains(line, "1 unconfined agent") {
		t.Errorf("amber lock at 110: %q", line)
	}
	// The keyboard request outlives the held keyboard note and what the
	// agent typed (80 columns, after a resize in the integration test).
	held.AgentText, held.AgentActiveAt = "echo released-c-$((40+2))", now.UTC().Format(time.RFC3339Nano)
	if line := stripSGR(renderStatus(statusSegments(held, uiState{session: "itd6c68378", now: now}), 80)); !strings.Contains(line, "agent asks for the keyboard") ||
		!strings.Contains(line, "1 unconfined agent") {
		t.Errorf("keyboard request at 80: %q", line)
	}
	// The line the person approves keeps its text; what the agent typed
	// goes first.
	confirm := proto.Status{State: proto.State{Shared: true, Agents: 1, Assurance: proto.AssuranceWeak,
		PendingConfirmation: &proto.Confirmation{Line: "$ echo confirmed-$((2+3))", Typed: "echo confirmed-$((2+3))"}}, WeakAgents: 1,
		AgentText: "echo confirmed-$((2+3))", AgentActiveAt: now.UTC().Format(time.RFC3339Nano)}
	if line := stripSGR(renderStatus(statusSegments(confirm, uiState{session: "it0784bc18", now: now}), 110)); !strings.Contains(line, "agent wants to run: $ echo confirmed-$((2+3)) (^] y / ^] n)") {
		t.Errorf("pending line at 110: %q", line)
	}
	// Narrow: the session name alone still shows.
	if line := stripSGR(renderStatus(statusSegments(st, ui), 16)); !strings.HasPrefix(line, " cotty:trabalho ") {
		t.Errorf("width 16: %q", line)
	}
	// The alerts share the room: a long attach request does not push the
	// weak agents out.
	line := stripSGR(renderStatus(statusSegments(st, ui), 70))
	if c := strings.Count(line, ">"); c == 0 {
		t.Errorf("width 70: nothing cut: %q", line)
	}
	if !strings.Contains(line, "weak") && !strings.Contains(line, "1 unc") {
		t.Errorf("width 70: weak agents pushed out: %q", line)
	}
}

// TestStatusOwnerCase: the line the owner saw, at the widths of the
// window before and after the resize, and at narrower ones.
func TestStatusOwnerCase(t *testing.T) {
	ui := uiState{session: "trabalho", now: time.Now()}
	st := ownerStatus()
	for _, w := range []int{204, 158, 80} {
		line := stripSGR(renderStatus(statusSegments(st, ui), w))
		if !strings.HasPrefix(line, " cotty:trabalho ") || !strings.Contains(line, " 1 agent from an untrusted cotty binary ") ||
			!strings.HasSuffix(line, " agents:1 weak ") || cells(line) != w {
			t.Errorf("width %d: %q", w, line)
		}
		if strings.Contains(line, "not started with cotty agent") {
			t.Errorf("width %d: a cotty agent run called not started with cotty agent: %q", w, line)
		}
	}
	// Narrower: the right segment shortens to the assurance, then goes;
	// the alert shortens before it is cut.
	line := stripSGR(renderStatus(statusSegments(st, ui), 64))
	if !strings.Contains(line, "untrusted cotty binary") || !strings.HasSuffix(line, " weak ") {
		t.Errorf("width 64: %q", line)
	}
	line = stripSGR(renderStatus(statusSegments(st, ui), 58))
	if !strings.Contains(line, "untrusted cotty binary") || strings.Contains(line, "weak") {
		t.Errorf("width 58: %q", line)
	}
	line = stripSGR(renderStatus(statusSegments(st, ui), 30))
	if !strings.Contains(line, "cotty:trabalho") || !strings.Contains(line, "1 weak agent") {
		t.Errorf("width 30: %q", line)
	}
}

// TestStatusWeakWording: each reason an agent is weak has its own words.
func TestStatusWeakWording(t *testing.T) {
	ui := uiState{session: "w", now: time.Now()}
	for _, tc := range []struct {
		st   proto.Status
		want []string
		not  []string
	}{
		{proto.Status{WeakAgents: 1}, []string{"1 unconfined agent (not started with cotty agent)"}, []string{"untrusted", "Landlock"}},
		{proto.Status{WeakAgents: 2, WeakUntrustedBinary: 2}, []string{"2 agents from an untrusted cotty binary"}, []string{"not started", "unconfined"}},
		{proto.Status{WeakAgents: 1, WeakNoLandlock: 1}, []string{"1 agent without Landlock"}, []string{"not started", "untrusted"}},
		{proto.Status{WeakAgents: 3, WeakUntrustedBinary: 1, WeakNoLandlock: 1},
			[]string{"1 unconfined agent (not started with cotty agent)", "1 agent from an untrusted cotty binary", "1 agent without Landlock"}, nil},
	} {
		tc.st.Shared, tc.st.Assurance = true, proto.AssuranceWeak
		line := stripSGR(renderStatus(statusSegments(tc.st, ui), 400))
		for _, w := range tc.want {
			if !strings.Contains(line, w) {
				t.Errorf("%+v: %q missing in %q", tc.st, w, line)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(line, w) {
				t.Errorf("%+v: %q in %q", tc.st, w, line)
			}
		}
	}
	for kind, want := range map[string]string{proto.WeakUntrustedBinary: "untrusted cotty binary",
		proto.WeakNoLandlock: "agent without Landlock", proto.WeakUnconfined: "agent not started with cotty agent", "": "agent not started with cotty agent"} {
		if got := proto.WeakReason(kind); got != want {
			t.Errorf("WeakReason(%q) = %q, want %q", kind, got, want)
		}
	}
}

// TestStatusLockKeepsReaderName: when the line does not fit, the lock's
// short form keeps the whole name of the program that reads the keys
// (matrix row u-fake-lock-pipeline: at 100 columns, with what the agent
// typed on the line, the lock read "sleep | pyt>" and hid python3).
func TestStatusLockKeepsReaderName(t *testing.T) {
	now := time.Now()
	st := proto.Status{AgentText: "sleep 3; sleep 6 | python3 /home/lab/cotty-bmatrix/20261203-201935/fakepw.py",
		AgentActiveAt: now.UTC().Format(time.RFC3339Nano)}
	st.Agents, st.Shared, st.Assurance = 1, true, proto.AssuranceConfined
	st.SecretInput = proto.SecretActive
	st.SecretProgram = &proto.Program{Name: "sleep | python3", Trust: proto.TrustOther, AgentStarted: true}
	for _, w := range []int{100, 80, 60} {
		line := stripSGR(renderStatus(statusSegments(st, uiState{session: "bm17680", now: now}), w))
		if !strings.Contains(line, "LOCK sleep | python3") {
			t.Errorf("width %d: %q", w, line)
		}
		if cells(line) != w {
			t.Errorf("width %d: line is %d cells", w, cells(line))
		}
	}
}
