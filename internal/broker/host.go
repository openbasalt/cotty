package broker

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/openbasalt/cotty/internal/audit"
	"github.com/openbasalt/cotty/internal/confine"
	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// A session whose terminal hosts an agent is out of every agent's reach
// (review: an agent read and could type into the session it ran in, its
// own conversation and permission prompts included, and other agents
// could too). Typing into such a terminal lands in the agent CLI's input
// box: one agent could instruct another as if it were the person, or
// answer its permission prompts.
//
// The broker owns the PTY and sees its process tree, which no agent can
// rearrange: the session's processes are the shell, its descendants and
// everything in the shell's kernel session or with the session pts as its
// controlling terminal. The session hosts an agent while one of them is
//
//   - `cotty agent` (the launcher, outside the agent's namespaces), its
//     init stage or its exec stage: the launcher is the person's process
//     and stays where the person started it; a confined agent cannot see,
//     signal or trace it, and when it ends the init stage and every
//     process of the agent are killed (Pdeathsig);
//   - `cotty mcp`: an agent CLI started without `cotty agent` in the
//     session (assurance weak) runs its MCP server as a child;
//   - in a cgroup named cotty-agent* (a `cotty agent` scope);
//   - a process of the session that connected as an agent (hostPeers):
//     an unconfined agent reading the terminal it runs in.
//
// What an unconfined agent can do against this: leave the session's
// process tree (setsid and a double fork, `systemd-run --user`) before it
// runs `cotty mcp`, or skip `cotty mcp` and open the pts itself. The
// rule then does not see it; such an agent already has every right of
// the person (docs/security.md, Assurance levels).
//
// While the session hosts an agent the broker withdraws the agent
// endpoint (agents do not even see the session's name in their
// directory), closes every agent connection, refuses new ones
// (agent_host), and hides what the terminal shows from agents as private
// mode does: rows written meanwhile read [private] once the agent exits
// and the session is reachable again.

// hostScanEvery is how often the session's processes are checked in the
// background; the check also runs at every poll while a new foreground
// job is young (it may still be the shell's fork before it execs `cotty
// agent`), at every agent hello, and before an agent op when the last
// check is older than hostFresh. A `cotty agent` started in the session
// does not wait for any of these: it announces itself with an agent hello
// before the agent starts (confine/announce_linux.go, conn.go hello).
const (
	hostScanEvery = time.Second
	hostFresh     = 250 * time.Millisecond
)

// hostProcRoot is where procfs is mounted (a variable for tests).
var hostProcRoot = "/proc"

// hostScanner finds agent processes on the session's terminal.
type hostScanner struct {
	shellPID int
	shellSID int
	tty      uint64
	// ttyDev and ttyIno identify the session pts as a file (its devpts
	// superblock and inode): a process whose terminal only has the same
	// number is on another devpts instance (ctlTTYIsSession).
	ttyDev, ttyIno uint64
	self           int
	cottyExe       string // base name of the cotty binary

	mu    sync.Mutex // one scan at a time
	at    time.Time
	on    bool
	why   string
	peers map[int]uint64 // session processes that connected as agents: pid -> start time

	// Agents bound to sessions (bound.go): boundAgent verifies an init
	// stage (peer.BoundAgent), selfPidNS is the broker's pid namespace,
	// notInit remembers processes that can never be an init stage, and
	// found is what the last scan found (every binding, any session).
	boundAgent func(pid int) (peer.AgentID, string)
	selfPidNS  string
	notInit    map[procKey]bool
	found      []peer.AgentID
}

// procStat is what the scan reads of one process.
type procStat struct {
	pid, ppid, sid int
	tty            uint64
	start          uint64
}

// hostingProc reports whether one process of the session is an agent
// process, and names it.
func (h *hostScanner) hostingProc(ps procStat) (string, bool) {
	dir := filepath.Join(hostProcRoot, strconv.Itoa(ps.pid))
	if start, ok := h.peers[ps.pid]; ok && start == ps.start {
		return fmt.Sprintf("an agent connection from pid %d", ps.pid), true
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		argv := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if len(argv) >= 2 {
			switch argv[1] {
			case confine.StageInit, confine.StageExec:
				return fmt.Sprintf("cotty agent (pid %d)", ps.pid), true
			case "agent", "mcp":
				base := filepath.Base(argv[0])
				if base == h.cottyExe || base == "cotty" {
					return fmt.Sprintf("cotty %s (pid %d)", argv[1], ps.pid), true
				}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cgroup")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 && peer.IsAgentCgroup(parts[2]) {
				return fmt.Sprintf("a process in agent cgroup %s (pid %d)", filepath.Base(parts[2]), ps.pid), true
			}
		}
	}
	return "", false
}

// scan walks the processes and reports whether one of the session's is
// an agent process.
func (h *hostScanner) scan() (bool, string) {
	ents, err := os.ReadDir(hostProcRoot)
	if err != nil {
		// Without /proc nothing can be told: fail closed.
		return true, "the session's processes cannot be read: " + err.Error()
	}
	var all []procStat
	children := map[int][]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == h.self {
			continue
		}
		st, err := readProcStat(pid)
		if err != nil {
			continue
		}
		all = append(all, st)
		children[st.ppid] = append(children[st.ppid], pid)
	}
	h.found = h.findBound(all)
	// Descendants of the shell, also those that left its kernel session.
	desc := map[int]bool{}
	if h.shellPID > 0 {
		stack := []int{h.shellPID}
		for len(stack) > 0 && len(desc) < 1<<16 {
			p := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if desc[p] {
				continue
			}
			desc[p] = true
			stack = append(stack, children[p]...)
		}
	}
	alive := map[int]bool{}
	for _, st := range all {
		inSession := desc[st.pid] || (h.shellSID > 0 && st.sid == h.shellSID) || (h.tty != 0 && st.tty == h.tty && h.onSessionPTS(st))
		if !inSession {
			continue
		}
		if s, ok := h.peers[st.pid]; ok && s == st.start {
			alive[st.pid] = true
		}
		if why, ok := h.hostingProc(st); ok {
			return true, why
		}
	}
	// Forget agent peers that ended.
	for pid := range h.peers {
		if !alive[pid] {
			delete(h.peers, pid)
		}
	}
	return false, ""
}

// onSessionPTS: a process outside the shell's tree and kernel session
// whose terminal has the session pts's number. It is on the session pts
// unless its descriptors (or its session leader's) show a pts of that
// number on another devpts instance only (ctlTTYIsSession); when they
// show nothing, it counts as on the session pts, as before.
func (h *hostScanner) onSessionPTS(st procStat) bool {
	if h.ttyDev == 0 && h.ttyIno == 0 {
		return true
	}
	for _, p := range []int{st.pid, st.sid} {
		if p <= 0 {
			continue
		}
		switch ptsOfProcess(hostProcRoot, p, h.tty, h.ttyDev, h.ttyIno) {
		case ptsSession:
			return true
		case ptsOther:
			return false
		}
	}
	return true
}

func readProcStat(pid int) (procStat, error) {
	b, err := os.ReadFile(filepath.Join(hostProcRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return procStat{}, err
	}
	s := string(b)
	end := strings.LastIndexByte(s, ')')
	if end < 0 {
		return procStat{}, fmt.Errorf("malformed stat")
	}
	f := strings.Fields(s[end+1:])
	if len(f) < 20 {
		return procStat{}, fmt.Errorf("short stat")
	}
	atoi := func(x string) int { n, _ := strconv.Atoi(x); return n }
	tty, _ := strconv.ParseInt(f[4], 10, 64)
	start, _ := strconv.ParseUint(f[19], 10, 64)
	return procStat{pid: pid, ppid: atoi(f[1]), sid: atoi(f[3]), tty: uint64(uint32(tty)), start: start}, nil
}

// newHostScanner is called once the shell runs.
func (b *Broker) newHostScanner() *hostScanner {
	return &hostScanner{shellPID: b.classifier.ShellPID, shellSID: b.classifier.ShellSID, tty: b.classifier.SessionTTY,
		ttyDev: b.ptsDev, ttyIno: b.ptsIno,
		self: os.Getpid(), cottyExe: filepath.Base(b.classifier.SelfExe), peers: map[int]uint64{},
		boundAgent: b.classifier.BoundAgent, selfPidNS: b.classifier.SelfPidNS, notInit: map[procKey]bool{}}
}

// hostCheck scans the session's processes when the last scan is older
// than maxAge (always with 0) and applies the result. It returns whether
// the session hosts an agent. It never runs under b.mu.
func (b *Broker) hostCheck(maxAge time.Duration) bool {
	h := b.host
	if h == nil {
		return false
	}
	h.mu.Lock()
	if maxAge > 0 && time.Since(h.at) < maxAge {
		on := h.on
		h.mu.Unlock()
		return on
	}
	on, why := h.scan()
	h.at, h.on, h.why = time.Now(), on, why
	found := h.found
	h.mu.Unlock()
	b.setHosting(on, why)
	b.setBound(found)
	return on
}

// noteAgentHere records a session process that connected as an agent:
// the session hosts an agent while that process runs.
func (b *Broker) noteAgentHere(pid int, start uint64) {
	h := b.host
	if h == nil {
		return
	}
	h.mu.Lock()
	h.peers[pid] = start
	h.at = time.Time{}
	h.mu.Unlock()
	b.hostCheck(0)
}

// hostLoop re-checks the session's processes every hostScanEvery and
// when the foreground job changes (hostKick).
func (b *Broker) hostLoop() {
	t := time.NewTicker(hostScanEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-b.hostKick:
		}
		b.mu.Lock()
		ended := b.ended
		b.mu.Unlock()
		if ended {
			return
		}
		b.hostCheck(0)
	}
}

// kickHostLocked asks hostLoop for a check now (the foreground job
// changed: `cotty agent` may have just taken the terminal).
func (b *Broker) kickHostLocked() {
	select {
	case b.hostKick <- struct{}{}:
	default:
	}
}

// setHosting applies a change of the host state: the agent endpoint is
// withdrawn and agent connections closed while an agent runs on the
// terminal, and what the terminal shows meanwhile is hidden from agents.
func (b *Broker) setHosting(on bool, why string) {
	b.mu.Lock()
	if on == b.hosting || b.ended {
		b.mu.Unlock()
		return
	}
	b.hosting = on
	b.hostWhy = why
	b.model.SetHostHidden(on)
	var agents []*conn
	if on {
		b.closeAgentLocked()
		for c := range b.conns {
			if c.role == proto.RoleAgent {
				agents = append(agents, c)
			}
		}
	} else {
		if b.shared {
			if err := b.openAgentLocked(); err != nil {
				b.shared = false
				b.logf("agent endpoint after the hosted agent ended: %v", err)
			}
		}
		// What changed while it was hidden reaches agents as one change.
		b.agentSeq++
		b.agentLastOutput = time.Now()
	}
	b.auditLocked(audit.Record{Event: audit.AgentHost, Data: map[string]any{"on": on, "why": why}})
	b.bumpLocked()
	redraw := !on && b.shellint
	b.mu.Unlock()
	for _, c := range agents {
		c.close()
	}
	if redraw {
		// The prompt the shell drew when the agent exited reads [private]
		// like the rest of what the terminal showed meanwhile; at an empty
		// prompt the shell draws it again as public output, as after
		// private mode (redrawAfterPrivate).
		go b.redrawAfterPrivate()
	}
}

// runsInSession reports whether an agent peer runs in this session (it,
// or an ancestor, is the shell or in the shell's kernel session).
func (b *Broker) runsInSession(c *conn) bool {
	shell, sid := b.classifier.ShellPID, b.classifier.ShellSID
	if shell <= 0 {
		return false
	}
	if c.info.PID == shell || (sid > 0 && c.info.SID == sid) ||
		(b.classifier.SessionTTY != 0 && c.info.TTYNr == b.classifier.SessionTTY && b.ctlTTYIsSession(c.info.PID, c.info.SID)) {
		return true
	}
	for _, p := range c.info.ChainPIDs {
		if p == shell {
			return true
		}
	}
	return false
}

// agentScope applies the scoping rules to an agent peer (agent role, and
// the info role of a peer that is not a person): a session whose
// terminal hosts an agent is out of reach, and a confined agent reaches
// only the sessions `cotty agent` bound it to. A peer that runs in this
// session's terminal makes it a host.
func (b *Broker) agentScope(c *conn) *proto.Error {
	if b.runsInSession(c) {
		b.noteAgentHere(c.info.PID, c.info.StartTime)
		return proto.Errorf(proto.ErrAgentHost, "the agent runs in this session's terminal; no agent may read or type there")
	}
	if b.hostCheck(0) {
		return proto.Errorf(proto.ErrAgentHost, "this session's terminal hosts an agent; no agent may read or type there")
	}
	bind := c.verdict.Agent.Binding
	if bind.Known && !bind.Allows(b.cfg.Name) {
		return proto.Errorf(proto.ErrNotBound, "this agent was started by cotty agent with the sessions %s; start it with --session %s to use this one",
			bind.String(), b.cfg.Name)
	}
	return nil
}

// agentLabel names an agent connection for the person's status line.
func agentLabel(c *conn) string {
	if c.verdict.Agent.Label != "" {
		return c.verdict.Agent.Label
	}
	return peer.WeakLabel(c.info)
}

// ctlTTYIsSession is asked when a peer's controlling terminal has the
// session pts's device number: is it this session's pts, or a pts with
// the same number on another devpts instance (a confined agent that
// opened a pty in its own /dev/pts)? The number /proc/PID/stat reports
// does not say which instance it came from; the peer's open files do.
// The peer's descriptors, then those of its session leader, are looked
// at: a descriptor on the session pts itself (same devpts superblock and
// inode) answers yes; a pts with the same number on another superblock,
// and none on the session pts, answers no. Anything else (descriptors
// not readable, no pts among them) answers yes, as before: the session is
// then kept from agents, which fails closed.
func (b *Broker) ctlTTYIsSession(pid, sid int) bool {
	if b.ptsDev == 0 && b.ptsIno == 0 {
		return true
	}
	for _, p := range []int{pid, sid} {
		if p <= 0 {
			continue
		}
		switch ptsOfProcess(procRoot, p, b.ptsRdev, b.ptsDev, b.ptsIno) {
		case ptsSession:
			return true
		case ptsOther:
			return false
		}
	}
	return true
}

// procRoot is where procfs is mounted (a variable for tests).
var procRoot = "/proc"

// ptsMatch is what a process's descriptors say about a pts number.
type ptsMatch int

const (
	ptsUnknown ptsMatch = iota // no descriptor with that device number (or unreadable)
	ptsSession                 // a descriptor on the session pts itself
	ptsOther                   // only descriptors on a pts of that number elsewhere
)

// maxFDsLooked bounds how many descriptors of one process are looked at.
const maxFDsLooked = 512

// ptsOfProcess looks at the open descriptors of pid for character
// devices with device number rdev, and tells whether one of them is the
// file dev/ino (the session pts).
func ptsOfProcess(proc string, pid int, rdev, dev, ino uint64) ptsMatch {
	dir := proc + "/" + strconv.Itoa(pid) + "/fd"
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ptsUnknown
	}
	res := ptsUnknown
	for i, e := range ents {
		if i >= maxFDsLooked {
			break
		}
		var st syscall.Stat_t
		// stat follows the descriptor to the open file itself, in
		// whatever mount namespace it was opened.
		if syscall.Stat(dir+"/"+e.Name(), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFCHR || uint64(st.Rdev) != rdev {
			continue
		}
		if uint64(st.Dev) == dev && uint64(st.Ino) == ino {
			return ptsSession
		}
		res = ptsOther
	}
	return res
}
