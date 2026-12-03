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
