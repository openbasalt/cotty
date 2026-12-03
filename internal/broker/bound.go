package broker

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// Agents bound to the session but not connected (review of 2026-12-03:
// the person's status line read agents:0 while a `cotty agent --session`
// run waited for its first tool call, and fell back from 2 to 1 while two
// agent CLIs were open). An agent's MCP server connects at its first tool
// call and may drop the connection when idle, so counting connections
// does not tell the person who may type into the session.
//
// The broker counts, besides its connections, the `cotty agent` runs that
// are bound to the session and alive. It finds them itself in /proc, from
// what no agent can forge (peer.BoundAgent): pid 1 of a pid namespace of
// its own, running the broker's own trusted binary as cotty agent's init
// stage, whose parent is the launcher (`cotty agent`, the person's process
// outside the agent's namespaces). The binding comes from the init
// stage's argv, the same place the broker reads it from when the agent
// connects. Nothing is announced to the broker, so nothing can be
// announced falsely: a confined agent can neither make such a process nor
// hide its own, and a program with the person's rights that starts
// `cotty agent --session NAME` has started a real agent that may connect.
//
// The search runs with the host scan (every second, and when the
// foreground job changes). When a bound agent's launcher ends, its init
// stage is killed (Pdeathsig): the broker watches each bound init stage
// with a pidfd and drops it the moment it exits, without waiting for the
// next scan.
//
// Weak agents (not started with cotty agent, started by a cotty binary
// the broker does not trust, or without Landlock) have no binding the
// broker can trust and are counted only while connected.

// maxBoundWatch bounds the pidfd watches of one broker; past it, bound
// agents that end are dropped at the next scan.
const maxBoundWatch = 64

// procKey names a process across pid reuse.
type procKey struct {
	pid   int
	start uint64
}

// findBound returns the bound agents among the processes the scan read.
// Processes that can never be an init stage (in the broker's own pid
// namespace, not pid 1 of theirs, or unreadable) are remembered by pid
// and start time and not read again. Runs under h.mu.
func (h *hostScanner) findBound(all []procStat) []peer.AgentID {
	if h.boundAgent == nil {
		return nil
	}
	seen := make(map[procKey]bool, len(all))
	var out []peer.AgentID
	for _, st := range all {
		k := procKey{st.pid, st.start}
		seen[k] = true
		if h.notInit[k] {
			continue
		}
		dir := filepath.Join(hostProcRoot, strconv.Itoa(st.pid))
		ns, err := os.Readlink(filepath.Join(dir, "ns", "pid"))
		if err != nil || ns == h.selfPidNS || nsPIDOf(dir) != 1 {
			// Another user's process, or not pid 1 of a pid namespace of
			// its own: a process never changes its pid namespace.
			h.notInit[k] = true
			continue
		}
		if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err != nil ||
			!strings.Contains(string(b), "\x00"+peer.InitStage) {
			// Maybe not exec'd yet: looked at again next time.
			continue
		}
		if id, why := h.boundAgent(st.pid); why == "" && id.InitStart == st.start {
			out = append(out, id)
		}
	}
	for k := range h.notInit {
		if !seen[k] {
			delete(h.notInit, k)
		}
	}
	return out
}

// nsPIDOf reads the pid of a process in its innermost pid namespace
// (NSpid's last field), -1 when it cannot.
func nsPIDOf(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "NSpid:"); ok {
			f := strings.Fields(v)
			if len(f) == 0 {
				return -1
			}
			n, err := strconv.Atoi(f[len(f)-1])
			if err != nil {
				return -1
			}
			return n
		}
	}
	return -1
}

// setBound records the bound agents a scan found; only those whose
// binding names this session count here. It never runs under b.mu.
func (b *Broker) setBound(found []peer.AgentID) {
	var mine []peer.AgentID
	for _, id := range found {
		if id.Binding.Allows(b.cfg.Name) {
			mine = append(mine, id)
		}
	}
	b.mu.Lock()
	if b.ended {
		b.mu.Unlock()
		return
	}
	changed := len(mine) != len(b.bound)
	old := make(map[procKey]bool, len(b.bound))
	for _, id := range b.bound {
		old[procKey{id.InitPID, id.InitStart}] = true
	}
	var fresh []peer.AgentID
	for _, id := range mine {
		k := procKey{id.InitPID, id.InitStart}
		if !old[k] {
			changed = true
			if !b.boundWatched[k] && len(b.boundWatched) < maxBoundWatch {
				b.boundWatched[k] = true
				fresh = append(fresh, id)
			}
		}
	}
	b.bound = mine
	if changed {
		b.bumpLocked()
	}
	b.mu.Unlock()
	for _, id := range fresh {
		k := procKey{id.InitPID, id.InitStart}
		if !watchExit(id.InitPID, id.InitStart, func() { b.boundEnded(k) }) {
			b.mu.Lock()
			delete(b.boundWatched, k)
			b.mu.Unlock()
		}
	}
}

// boundEnded drops a bound agent whose init stage exited (its launcher
// ended).
func (b *Broker) boundEnded(k procKey) {
	b.mu.Lock()
	delete(b.boundWatched, k)
	kept := b.bound[:0:0]
	for _, id := range b.bound {
		if id.InitPID != k.pid || id.InitStart != k.start {
			kept = append(kept, id)
		}
	}
	if len(kept) != len(b.bound) {
		b.bound = kept
		b.bumpLocked()
	}
	b.mu.Unlock()
}

// idleAgentsLocked counts the bound agents with no agent connection from
// them (matched by their init stage). None while the session hosts an
// agent: no agent may reach it then.
func (b *Broker) idleAgentsLocked() int {
	if b.hosting || len(b.bound) == 0 {
		return 0
	}
	connected := map[procKey]bool{}
	for c := range b.conns {
		if c.role == proto.RoleAgent && c.verdict.Agent.InitPID > 0 {
			connected[procKey{c.verdict.Agent.InitPID, c.verdict.Agent.InitStart}] = true
		}
	}
	n := 0
	for _, id := range b.bound {
		if !connected[procKey{id.InitPID, id.InitStart}] {
			n++
		}
	}
	return n
}

// watchExit calls ended once the process pid (with that start time) has
// exited. It returns false when it cannot watch it (a variable for
// tests).
var watchExit = func(pid int, start uint64, ended func()) bool {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return false
	}
	// The pidfd refers to whatever has the pid now: make sure it is the
	// process that was found.
	if st, err := peer.ReadStat(pid); err != nil || st.StartTime != start {
		_ = unix.Close(fd)
		return false
	}
	go func() {
		defer unix.Close(fd)
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			if _, err := unix.Poll(fds, -1); err != unix.EINTR {
				break
			}
		}
		ended()
	}()
	return true
}
