package broker

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// infoConn is an info connection whose frames the test reads from out.
func infoConn(b *Broker, person bool) *conn {
	return &conn{b: b, role: proto.RoleInfo, out: make(chan outFrame, 1024), done: make(chan struct{}),
		events: map[string]bool{}, verdict: peer.Verdict{Person: person, Assurance: proto.AssuranceWeak}}
}

// infoEvents returns the info events queued on c.
func infoEvents(t *testing.T, c *conn) []proto.Info {
	t.Helper()
	var out []proto.Info
	for {
		select {
		case f := <-c.out:
			var ev struct {
				Event string     `json:"event"`
				Data  proto.Info `json:"data"`
			}
			if json.Unmarshal(f.b, &ev) == nil && ev.Event == proto.EventInfo {
				out = append(out, ev.Data)
			}
		default:
			return out
		}
	}
}

// TestInfoPersonView: what waits for the person is in the info result of
// a person peer only; an agent's info result has none of it.
func TestInfoPersonView(t *testing.T) {
	b := testBroker(t)
	b.mu.Lock()
	b.secretRaw, b.secretReported = true, true
	b.secretProg = &proto.Program{PID: 42, Name: "sudo", Trust: proto.TrustSystem, AgentStarted: true}
	b.agentRequestsKeyboard = true
	b.pending = &proto.Confirmation{Line: "rm -rf build", Typed: "rm -rf build"}
	b.pendingAttach[7] = &attachReq{}
	b.hosting = true
	b.mu.Unlock()

	person, _ := b.op(infoConn(b, true), proto.Request{Op: "info"})
	pi := person.(proto.Info)
	at := pi.Attention
	if at == nil || at.SecretPrompt == nil || at.SecretPrompt.Name != "sudo" || at.SecretPrompt.Trust != proto.TrustSystem ||
		!at.SecretPrompt.AgentStarted || !at.KeyboardRequest || !at.Confirmation || at.AttachRequests != 1 || !pi.HostsAgent {
		t.Fatalf("person view: %+v attention %+v", pi, at)
	}
	if b2, _ := json.Marshal(pi); strings.Contains(string(b2), "rm -rf build") {
		t.Errorf("the info result carries the held line: %s", b2)
	}

	agent, _ := b.op(infoConn(b, false), proto.Request{Op: "info"})
	ai := agent.(proto.Info)
	if ai.Attention != nil || ai.HostsAgent || ai.IdleAgents != 0 {
		t.Errorf("agent view carries the person's: %+v", ai)
	}
}

// TestWatch: a person peer's info connection gets an info event when the
// info changes, and none for a change it does not show (output); an
// agent peer may not watch.
func TestWatch(t *testing.T) {
	b := testBroker(t)
	if _, e := b.op(infoConn(b, false), proto.Request{Op: "watch"}); e == nil || e.Code != proto.ErrForbidden {
		t.Fatalf("agent watch: want forbidden, got %v", e)
	}
	ctl := infoConn(b, true)
	ctl.role = proto.RoleAgent
	if _, e := b.op(ctl, proto.Request{Op: "watch"}); e == nil || e.Code != proto.ErrForbidden {
		t.Fatalf("watch on another role: want forbidden, got %v", e)
	}

	c := infoConn(b, true)
	if _, e := b.op(c, proto.Request{Op: "watch"}); e != nil {
		t.Fatalf("person watch: %v", e)
	}
	go b.notifier()
	defer func() {
		b.mu.Lock()
		b.ended = true
		b.bumpLocked()
		b.mu.Unlock()
	}()
	time.Sleep(100 * time.Millisecond)
	evs := infoEvents(t, c)
	if len(evs) != 1 || evs[0].Session != "t1" || evs[0].Attention != nil {
		t.Fatalf("first events: %+v", evs)
	}
	// Output moves nothing the watcher sees.
	for i := 0; i < 5; i++ {
		b.mu.Lock()
		b.agentSeq++
		b.bumpLocked()
		b.mu.Unlock()
		time.Sleep(40 * time.Millisecond)
	}
	if evs := infoEvents(t, c); len(evs) != 0 {
		t.Fatalf("events for output: %+v", evs)
	}
	b.mu.Lock()
	b.agentRequestsKeyboard = true
	b.bumpLocked()
	b.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	evs = infoEvents(t, c)
	if len(evs) != 1 || evs[0].Attention == nil || !evs[0].Attention.KeyboardRequest {
		t.Fatalf("keyboard request: %+v", evs)
	}
	// It does not count as a person attached.
	if evs[0].Persons != 0 {
		t.Errorf("the watcher counts as a person: %+v", evs[0])
	}
}
