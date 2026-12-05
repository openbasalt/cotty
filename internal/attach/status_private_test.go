package attach

import (
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
)

// TestStatusPrivateHistory: in private mode the status line says plainly
// when the shell's history is not covered (no shell integration, a nested
// shell, ssh, a REPL), and only then.
func TestStatusPrivateHistory(t *testing.T) {
	st := proto.Status{State: proto.State{Private: true, Shared: true, Agents: 1, Assurance: "confined"}}
	ui := uiState{session: "w", now: time.Now()}
	line := renderStatus(statusSegments(st, ui), 200)
	if !strings.Contains(line, "PRIVATE: screen hidden, history not covered") {
		t.Errorf("no warning without integration: %q", line)
	}
	st.HistoryCovered = true
	line = renderStatus(statusSegments(st, ui), 200)
	if !strings.Contains(line, "PRIVATE") || strings.Contains(line, "not covered") {
		t.Errorf("covered history still warned about: %q", line)
	}
	st.Private = false
	st.HistoryCovered = false
	line = renderStatus(statusSegments(st, ui), 200)
	if strings.Contains(line, "PRIVATE") || strings.Contains(line, "history") {
		t.Errorf("private segment outside private mode: %q", line)
	}
}

// TestStatusLineRoot (issue #21): while the foreground job runs as root
// the whole line turns red and says ROOT in words (monochrome terminals).
func TestStatusLineRoot(t *testing.T) {
	st := proto.Status{State: proto.State{Assurance: "confined", Shared: true,
		Foreground: &proto.Program{PID: 7, Name: "sudo", Root: true}}}
	line := renderStatus(statusSegments(st, uiState{session: "work"}), 100)
	if !strings.Contains(line, "# ROOT: sudo") || !strings.Contains(line, sgrRootBar) || !strings.Contains(line, sgrRoot) {
		t.Fatalf("root line: %q", line)
	}
	// Narrow: the word stays.
	if narrow := renderStatus(statusSegments(st, uiState{session: "work"}), 24); !strings.Contains(narrow, "ROOT") {
		t.Fatalf("narrow root line: %q", narrow)
	}
	st.Foreground.Root = false
	if line := renderStatus(statusSegments(st, uiState{session: "work"}), 100); strings.Contains(line, "ROOT") || strings.Contains(line, sgrRootBar) {
		t.Fatalf("not root: %q", line)
	}
}
