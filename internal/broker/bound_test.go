package broker

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/openbasalt/cotty/internal/confine"
	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// nsProc gives a fake process a pid namespace link and an NSpid line.
func nsProc(t *testing.T, pid int, pidNS, nspid string) {
	t.Helper()
	d := filepath.Join(hostProcRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(d, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pidNS, filepath.Join(d, "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "status"), []byte("Name:\tx\nNSpid:\t"+nspid+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// boundProcs is baseProcs with a cotty agent run outside the session
// (launcher 700, init stage 701) and a process in the broker's pid
// namespace that only calls itself an init stage.
func boundProcs(t *testing.T) {
	t.Helper()
	writeFakeProc(t, append(baseProcs(),
		fakeProc{pid: 700, ppid: 1, sid: 700, tty: 34830, argv: []string{"/usr/bin/cotty", "agent", "--session", "t1", "--", "claude"}},
		fakeProc{pid: 701, ppid: 700, sid: 701, argv: []string{"/proc/self/exe", confine.StageInit, "--cotty-sessions=t1"}},
		fakeProc{pid: 702, ppid: 1, sid: 702, argv: []string{"/proc/self/exe", confine.StageInit, "--cotty-sessions=t1"}},
	))
	nsProc(t, 300, "pid:[2]", "300")
	nsProc(t, 700, "pid:[2]", "700")
	nsProc(t, 701, "pid:[9]", "701\t1")
	nsProc(t, 702, "pid:[2]", "702")
}

// boundBroker is a host broker whose bound agent check accepts the init
// stage at pid 701 with the given binding (the kernel checks themselves
// are peer.BoundAgent's, tested in internal/peer), and records the exit
// watches.
func boundBroker(t *testing.T, bind peer.Binding) (*Broker, *exitWatches) {
	t.Helper()
	b := hostBroker(t)
	b.host.selfPidNS = "pid:[2]"
	b.host.boundAgent = func(pid int) (peer.AgentID, string) {
		if pid != 701 {
			return peer.AgentID{}, "not an init stage"
		}
		return peer.AgentID{Label: "claude 701", Binding: bind, InitPID: 701, InitStart: 1701}, ""
	}
	w := &exitWatches{ended: map[procKey]func(){}}
	old := watchExit
	watchExit = func(pid int, start uint64, ended func()) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.ended[procKey{pid, start}] = ended
		return true
	}
	t.Cleanup(func() { watchExit = old })
	b.mu.Lock()
	b.shared = true
	b.mu.Unlock()
	return b, w
}

type exitWatches struct {
	mu    sync.Mutex
	ended map[procKey]func()
}

func (w *exitWatches) fire(k procKey) bool {
	w.mu.Lock()
	f := w.ended[k]
	w.mu.Unlock()
	if f == nil {
		return false
	}
	f()
	return true
}

func idleOf(b *Broker) (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.statusLocked()
	return st.Agents, st.IdleAgents
}

// TestBoundAgentIdle: a cotty agent run bound to the session counts as an
// idle agent before its MCP server connects, as connected once it does,
// and is gone the moment its init stage exits (its launcher ended).
func TestBoundAgentIdle(t *testing.T) {
	boundProcs(t)
	b, w := boundBroker(t, peer.Binding{Known: true, Sessions: []string{"t1"}})
	b.hostCheck(0)
	if a, idle := idleOf(b); a != 0 || idle != 1 {
		t.Fatalf("bound, not connected: agents %d idle %d, want 0 and 1", a, idle)
	}
	if info := b.info(); info.IdleAgents != 1 {
		t.Errorf("info: idle %d", info.IdleAgents)
	}
	// Its MCP server connects.
	c := agentConnFor(b, peer.Info{PID: 705, SID: 701}, peer.AgentID{Label: "claude 701", InitPID: 701, InitStart: 1701,
		Binding: peer.Binding{Known: true, Sessions: []string{"t1"}}}, proto.AssuranceConfined)
	b.register(c)
	if a, idle := idleOf(b); a != 1 || idle != 0 {
		t.Errorf("connected: agents %d idle %d, want 1 and 0", a, idle)
	}
	// It drops the idle connection: idle again, not gone.
	b.dropConn(c)
	if a, idle := idleOf(b); a != 0 || idle != 1 {
		t.Errorf("after the connection dropped: agents %d idle %d, want 0 and 1", a, idle)
	}
	// The launcher ends: the init stage exits, the watch fires, and the
	// agent is gone without waiting for a scan.
	if !w.fire(procKey{701, 1701}) {
		t.Fatal("no exit watch on the bound init stage")
	}
	if _, idle := idleOf(b); idle != 0 {
		t.Errorf("after the launcher ended: idle %d", idle)
	}
	// The next scan does not find it either.
	writeFakeProc(t, baseProcs())
	b.hostCheck(0)
	if _, idle := idleOf(b); idle != 0 {
		t.Errorf("after the next scan: idle %d", idle)
	}
}

// TestBoundAgentScope: only agents whose binding names this session (or
// --all-sessions) count; none count while the session hosts an agent.
func TestBoundAgentScope(t *testing.T) {
	cases := map[string]struct {
		bind peer.Binding
		want int
	}{
		"this session":  {peer.Binding{Known: true, Sessions: []string{"build", "t1"}}, 1},
		"all sessions":  {peer.Binding{Known: true, All: true}, 1},
		"other session": {peer.Binding{Known: true, Sessions: []string{"build"}}, 0},
		"no session":    {peer.Binding{Known: true}, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			boundProcs(t)
			b, _ := boundBroker(t, c.bind)
			b.hostCheck(0)
			if _, idle := idleOf(b); idle != c.want {
				t.Errorf("idle %d, want %d", idle, c.want)
			}
		})
	}
	// The process in the broker's own pid namespace that calls itself an
	// init stage is never even checked.
	boundProcs(t)
	b, _ := boundBroker(t, peer.Binding{Known: true, All: true})
	checked := map[int]bool{}
	inner := b.host.boundAgent
	b.host.boundAgent = func(pid int) (peer.AgentID, string) { checked[pid] = true; return inner(pid) }
	b.hostCheck(0)
	if checked[702] || !checked[701] {
		t.Errorf("checked %v, want 701 only", checked)
	}
	// Hosting: no agent may reach the session, none is idle.
	b.mu.Lock()
	b.hosting = true
	st := b.statusLocked()
	b.mu.Unlock()
	if st.IdleAgents != 0 {
		t.Errorf("idle %d while hosting", st.IdleAgents)
	}
}
