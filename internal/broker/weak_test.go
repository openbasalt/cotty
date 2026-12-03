package broker

import (
	"testing"

	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// TestWeakKindsInStatus: the person's status counts weak agents by why
// they are weak, and the state and info say why in a few words: an agent
// cotty agent started from an untrusted binary is not reported as one
// that was not started with cotty agent.
func TestWeakKindsInStatus(t *testing.T) {
	b := testBroker(t)
	b.classifier.ExeTrusted, b.classifier.ExeReason = true, ""
	add := func(pid int, assurance, kind string) {
		c := testConn(pid, 0)
		c.b = b
		c.role = proto.RoleAgent
		c.verdict = peer.Verdict{Assurance: assurance, WeakKind: kind, Agent: peer.AgentID{Label: "x"}}
		b.register(c)
	}
	state := func() (proto.Status, proto.State, proto.Info) {
		b.mu.Lock()
		st, s := b.statusLocked(), b.stateLocked()
		b.mu.Unlock()
		return st, s, b.info()
	}
	add(601, proto.AssuranceConfined, "")
	if st, s, info := state(); st.WeakAgents != 0 || s.AssuranceReason != "" || info.Assurance != proto.AssuranceConfined || info.AssuranceReason != "" {
		t.Fatalf("confined agent: %+v %+v %+v", st, s, info)
	}
	add(602, proto.AssuranceWeak, proto.WeakUntrustedBinary)
	st, s, info := state()
	if st.WeakAgents != 1 || st.WeakUntrustedBinary != 1 || st.WeakNoLandlock != 0 {
		t.Errorf("untrusted binary counts: %+v", st)
	}
	if s.Assurance != proto.AssuranceWeak || s.AssuranceReason != "untrusted cotty binary" || info.AssuranceReason != "untrusted cotty binary" {
		t.Errorf("untrusted binary reason: state %q %q, info %q", s.Assurance, s.AssuranceReason, info.AssuranceReason)
	}
	add(603, proto.AssuranceWeak, proto.WeakNoLandlock)
	add(604, proto.AssuranceWeak, proto.WeakUnconfined)
	st, s, _ = state()
	if st.WeakAgents != 3 || st.WeakUntrustedBinary != 1 || st.WeakNoLandlock != 1 {
		t.Errorf("mixed counts: %+v", st)
	}
	// An agent not started with cotty agent is the one to name.
	if s.AssuranceReason != "agent not started with cotty agent" {
		t.Errorf("mixed reason %q", s.AssuranceReason)
	}
	// A broker whose own binary is untrusted names that first.
	b.classifier.ExeTrusted = false
	if _, s, _ = state(); s.AssuranceReason != "untrusted cotty binary" {
		t.Errorf("untrusted broker reason %q", s.AssuranceReason)
	}
}
