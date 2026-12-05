package broker

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/openbasalt/cotty/internal/confine"
	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// fakeProc is one process of a fake /proc tree for the host scan.
type fakeProc struct {
	pid, ppid, sid int
	tty            uint64
	argv           []string
	cgroup         string
}

func writeFakeProc(t *testing.T, procs []fakeProc) {
	t.Helper()
	root := t.TempDir()
	for _, p := range procs {
		d := filepath.Join(root, strconv.Itoa(p.pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(p.pid) + " (x) S " + strconv.Itoa(p.ppid) + " " + strconv.Itoa(p.pid) + " " + strconv.Itoa(p.sid) +
			" " + strconv.FormatUint(p.tty, 10) + " -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + strconv.Itoa(1000+p.pid) + " 0 0"
		cg := p.cgroup
		if cg == "" {
			cg = "/user.slice/user-1000.slice/session-1.scope"
		}
		files := map[string]string{"stat": stat, "cmdline": strings.Join(p.argv, "\x00") + "\x00", "cgroup": "0::" + cg + "\n"}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := hostProcRoot
	hostProcRoot = root
	t.Cleanup(func() { hostProcRoot = old })
}

const sessTTY = 34823 // pts/7

func hostBroker(t *testing.T) *Broker {
	t.Helper()
	b := testBroker(t)
	b.classifier.ShellPID, b.classifier.ShellSID, b.classifier.SessionTTY = 310, 310, sessTTY
	b.classifier.SelfExe = "/usr/bin/cotty"
	b.host = b.newHostScanner()
	b.host.self = 300
	return b
}

func baseProcs() []fakeProc {
	return []fakeProc{
		{pid: 300, ppid: 1, sid: 300, argv: []string{"cotty", "__broker"}},
		{pid: 310, ppid: 300, sid: 310, tty: sessTTY, argv: []string{"-bash"}},
		{pid: 320, ppid: 310, sid: 310, tty: sessTTY, argv: []string{"vim", "notes"}},
		// Another session of the person, with its own agent.
		{pid: 400, ppid: 1, sid: 400, tty: 34824, argv: []string{"-bash"}},
		{pid: 410, ppid: 400, sid: 400, tty: 34824, argv: []string{"/usr/bin/cotty", "agent", "--session", "t1", "--", "claude"}},
	}
}

func TestHostScan(t *testing.T) {
	cases := map[string]struct {
		extra []fakeProc
		want  bool
	}{
		"plain session": {nil, false},
		// cotty agent run in the session: the launcher.
		"launcher": {[]fakeProc{{pid: 330, ppid: 310, sid: 310, tty: sessTTY,
			argv: []string{"/usr/bin/cotty", "agent", "--in-scope=cotty-agent-1.scope", "--", "claude"}, cgroup: "/user.slice/cotty-agent-1.scope"}}, true},
		// Its init stage alone (started as /proc/self/exe, comm "exe").
		"init stage": {[]fakeProc{{pid: 331, ppid: 310, sid: 310, tty: sessTTY, argv: []string{"/proc/self/exe", confine.StageInit}}}, true},
		// An unconfined agent CLI's MCP server.
		"cotty mcp": {[]fakeProc{{pid: 332, ppid: 320, sid: 310, tty: sessTTY, argv: []string{"node"}},
			{pid: 333, ppid: 332, sid: 310, argv: []string{"cotty", "mcp"}}}, true},
		// A job that left the shell's kernel session (setsid) but is still
		// its descendant.
		"setsid descendant": {[]fakeProc{{pid: 334, ppid: 320, sid: 334, argv: []string{"/usr/bin/cotty", "mcp"}}}, true},
		// In the session's process group by terminal only.
		"by terminal": {[]fakeProc{{pid: 335, ppid: 1, sid: 999, tty: sessTTY, argv: []string{"cotty", "agent"}}}, true},
		// A cotty-agent cgroup in the session.
		"agent cgroup": {[]fakeProc{{pid: 336, ppid: 310, sid: 310, argv: []string{"node"}, cgroup: "/user.slice/app.slice/cotty-agent-9.scope"}}, true},
		// Other cotty commands are not agents.
		"cotty attach": {[]fakeProc{{pid: 337, ppid: 310, sid: 310, argv: []string{"cotty", "attach", "other"}}}, false},
		// A program that only names itself after the stage elsewhere.
		"outside session": {[]fakeProc{{pid: 500, ppid: 1, sid: 500, argv: []string{"cotty", "agent"}}}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			writeFakeProc(t, append(baseProcs(), c.extra...))
			b := hostBroker(t)
			on, why := b.host.scan()
			if on != c.want {
				t.Fatalf("hosting %v (%s), want %v", on, why, c.want)
			}
		})
	}
}

// agentConnFor is an agent connection with the given peer and identity.
func agentConnFor(b *Broker, in peer.Info, id peer.AgentID, assurance string) *conn {
	c := testConn(in.PID, in.TTYNr)
	c.b, c.info = b, in
	c.verdict = peer.Verdict{Assurance: assurance, Agent: id}
	c.role = proto.RoleAgent
	return c
}

func TestAgentScope(t *testing.T) {
	writeFakeProc(t, baseProcs())
	b := hostBroker(t)
	outside := peer.Info{PID: 600, SID: 600, TTYNr: 0, ChainPIDs: []int{599, 1}}
	bound := peer.AgentID{Label: "claude 601", Binding: peer.Binding{Known: true, Sessions: []string{"t1"}}, InitPID: 601}
	other := peer.AgentID{Label: "codex 701", Binding: peer.Binding{Known: true, Sessions: []string{"build"}}, InitPID: 701}
	all := peer.AgentID{Label: "x 801", Binding: peer.Binding{Known: true, All: true}, InitPID: 801}
	none := peer.AgentID{Label: "y 901", Binding: peer.Binding{Known: true}, InitPID: 901}

	if e := b.agentScope(agentConnFor(b, outside, bound, proto.AssuranceConfined)); e != nil {
		t.Errorf("agent bound to t1 refused: %v", e)
	}
	if e := b.agentScope(agentConnFor(b, outside, all, proto.AssuranceConfined)); e != nil {
		t.Errorf("--all-sessions agent refused: %v", e)
	}
	for name, id := range map[string]peer.AgentID{"bound elsewhere": other, "bound to none": none} {
		if e := b.agentScope(agentConnFor(b, outside, id, proto.AssuranceConfined)); e == nil || e.Code != proto.ErrNotBound {
			t.Errorf("%s: want not_bound, got %v", name, e)
		}
	}
	// A weak agent has no binding the broker can trust: not enforced.
	if e := b.agentScope(agentConnFor(b, outside, peer.AgentID{Label: "node 600"}, proto.AssuranceWeak)); e != nil {
		t.Errorf("weak agent outside the session refused: %v", e)
	}
	// An agent that runs in this session's terminal (here a weak one: a
	// descendant of the shell) is refused, and the session becomes a host
	// for every agent.
	inside := peer.Info{PID: 340, SID: 310, TTYNr: sessTTY, StartTime: 1340, ChainPIDs: []int{320, 310, 300, 1}}
	writeFakeProc(t, append(baseProcs(), fakeProc{pid: 340, ppid: 320, sid: 310, tty: sessTTY, argv: []string{"python3", "probe.py"}}))
	b.host.self = 300
	if e := b.agentScope(agentConnFor(b, inside, peer.AgentID{Label: "python3 340"}, proto.AssuranceWeak)); e == nil || e.Code != proto.ErrAgentHost {
		t.Fatalf("agent in its own session: want agent_host, got %v", e)
	}
	b.mu.Lock()
	hosting := b.hosting
	b.mu.Unlock()
	if !hosting {
		t.Fatal("the session does not count as a host after an agent connected from it")
	}
	if e := b.agentScope(agentConnFor(b, outside, bound, proto.AssuranceConfined)); e == nil || e.Code != proto.ErrAgentHost {
		t.Errorf("bound agent while the session hosts another: want agent_host, got %v", e)
	}
	// The agent process ends: the session is reachable again.
	writeFakeProc(t, baseProcs())
	if b.hostCheck(0) {
		t.Fatal("still hosting after the agent ended")
	}
	if e := b.agentScope(agentConnFor(b, outside, bound, proto.AssuranceConfined)); e != nil {
		t.Errorf("after the hosted agent ended: %v", e)
	}
}

// TestHostingHidesRows: what the terminal shows while it hosts an agent
// reads [private] for agents afterwards, and connected agents are closed.
func TestHostingHidesRows(t *testing.T) {
	b := hostBroker(t)
	c := agentConnFor(b, peer.Info{PID: 600}, peer.AgentID{}, proto.AssuranceWeak)
	c.c = unixPair(t)
	b.mu.Lock()
	b.conns[c] = true
	b.mu.Unlock()
	if err := b.model.Write([]byte("before\r\n")); err != nil {
		t.Fatal(err)
	}
	b.setHosting(true, "test")
	select {
	case <-c.done:
	default:
		t.Error("an agent connection stayed open while the session hosts an agent")
	}
	secret := "HOSTED-CONVERSATION-42"
	if err := b.model.Write([]byte(secret + "\r\n")); err != nil {
		t.Fatal(err)
	}
	b.setHosting(false, "")
	sc, perr := b.screen(0)
	if perr != nil {
		t.Fatal(perr)
	}
	text := strings.Join(sc.Rows, "\n")
	if strings.Contains(text, secret) || !strings.Contains(text, "before") || !strings.Contains(text, "[private]") {
		t.Errorf("rows written while hosting not hidden:\n%s", text)
	}
	st := b.statusLocked()
	if st.HostsAgent {
		t.Error("status still says hosting")
	}
}

// unixPair returns one end of a connected Unix socket pair.
func unixPair(t *testing.T) *net.UnixConn {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skip(err)
	}
	f0, f1 := os.NewFile(uintptr(fds[0]), "a"), os.NewFile(uintptr(fds[1]), "b")
	t.Cleanup(func() { f1.Close() })
	c, err := net.FileConn(f0)
	f0.Close()
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.UnixConn)
}

// standInShell starts a session leader on a pty (the foreground job) and
// a broker on its master.
func standInShell(t *testing.T) (*Broker, *os.File) {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { tty.Close() })
	tio, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
	if err != nil {
		t.Skip(err)
	}
	// Raw, as a line editor reads: every byte is readable at once.
	tio.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG
	tio.Iflag &^= unix.ICRNL
	if err := unix.IoctlSetTermios(int(tty.Fd()), unix.TCSETS, tio); err != nil {
		t.Skip(err)
	}
	cmd := exec.Command("sleep", "30")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	b := testBroker(t)
	b.ptmx = ptmx
	if err := b.pollablePTY(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.ptmx.Close() })
	b.classifier.ShellPID = cmd.Process.Pid
	b.pollTTY()
	b.mu.Lock()
	ok := b.atPromptLocked(false)
	b.mu.Unlock()
	if !ok {
		t.Fatalf("setup: the stand-in shell is not the foreground job")
	}
	return b, tty
}

// drainTTY returns what reached the line editor within d.
func drainTTY(t *testing.T, tty *os.File, d time.Duration) string {
	t.Helper()
	// Fd once: every call puts the file back in blocking mode.
	fd := int(tty.Fd())
	_ = unix.SetNonblock(fd, true)
	var out []byte
	buf := make([]byte, 256)
	for end := time.Now().Add(d); time.Now().Before(end); {
		n, _ := syscall.Read(fd, buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	return string(out)
}

// TestKeyPendingRefusesAgent: the person's Esc (or C-], or C-x) left the
// line editor waiting for the next key; an agent command typed now would
// lose its first character to it (`echo` ran as M-e and `cho`). The
// agent is refused, nothing of its text reaches the PTY, and once the
// person finished the key its command arrives whole.
func TestKeyPendingRefusesAgent(t *testing.T) {
	for _, key := range []string{"\x1b", "\x1d", "\x18", "\x1b5"} {
		t.Run(strconv.Quote(key), func(t *testing.T) {
			b, tty := standInShell(t)
			b.personInput([]byte(key))
			b.mu.Lock()
			b.lastPersonInput = time.Now().Add(-time.Minute) // long after: not person_typing
			b.mu.Unlock()
			if got := drainTTY(t, tty, 100*time.Millisecond); got != key {
				t.Fatalf("the person's key reached the PTY as %q", got)
			}
			c := testConn(os.Getpid(), 0)
			c.b = b
			if _, perr := b.agentType(c, "echo hi", true, nil); perr == nil || perr.Code != proto.ErrKeyPending {
				t.Fatalf("agent typed after a pending %q: %v", key, perr)
			}
			if got := drainTTY(t, tty, 100*time.Millisecond); got != "" {
				t.Fatalf("refused agent text reached the PTY: %q", got)
			}
			b.mu.Lock()
			st := b.statusLocked()
			mayType := b.liveStateLocked().AgentMayType
			b.mu.Unlock()
			if st.KeyPending == "" || mayType {
				t.Errorf("status does not show the pending key (%q) or agents may type (%v)", st.KeyPending, mayType)
			}
			// The person finishes it (C-c here; any key that completes it).
			b.personInput([]byte{0x03})
			b.mu.Lock()
			b.lastPersonInput = time.Now().Add(-time.Minute)
			b.mu.Unlock()
			_ = drainTTY(t, tty, 50*time.Millisecond)
			if _, perr := b.agentType(c, "echo hi", true, nil); perr != nil {
				t.Fatalf("agent refused after the key was finished: %v", perr)
			}
			if got := drainTTY(t, tty, 200*time.Millisecond); got != "echo hi\r" {
				t.Fatalf("agent text arrived as %q", got)
			}
		})
	}
}

// An agent's own open sequence does not block it (Esc then b in two
// calls is M-b), but it blocks another agent.
func TestKeyPendingByAgent(t *testing.T) {
	b, tty := standInShell(t)
	a1, a2 := testConn(os.Getpid(), 0), testConn(os.Getpid(), 0)
	a1.b, a2.b = b, b
	if _, perr := b.agentType(a1, "", false, []string{"Esc"}); perr != nil {
		t.Fatal(perr)
	}
	if _, perr := b.agentType(a2, "echo hi", false, nil); perr == nil || perr.Code != proto.ErrKeyPending {
		t.Fatalf("another agent typed into the first one's open sequence: %v", perr)
	}
	if _, perr := b.agentType(a1, "b", false, nil); perr != nil {
		t.Fatalf("the agent could not finish its own sequence: %v", perr)
	}
	if got := drainTTY(t, tty, 200*time.Millisecond); got != "\x1bb" {
		t.Fatalf("PTY got %q", got)
	}
	if _, perr := b.agentType(a2, "echo hi", false, nil); perr != nil {
		t.Fatalf("second agent still refused: %v", perr)
	}
}

// A job that takes the terminal ends the line editor's sequence.
func TestKeyPendingResetOnJob(t *testing.T) {
	var k keySeq
	k.feed([]byte{0x1b}, nil)
	b := testBroker(t)
	b.keys = k
	b.mu.Lock()
	b.fgPgid = 1
	b.applyTTYLocked(ttyState{ok: true, pgid: 2, echo: true})
	_, _, pending := b.keys.pending()
	b.mu.Unlock()
	if pending {
		t.Error("pending key kept after the foreground job changed")
	}
}

// TestInfoFromInsideKeepsSession (issue #23): `cotty ls` typed in a
// shared session asks the session's broker with the info role. The
// connection is refused (the process runs in the session's terminal), but
// the session does not become an agent host: the agents it is shared with
// keep their connections. An agent hello from inside still makes it one.
func TestInfoFromInsideKeepsSession(t *testing.T) {
	inside := peer.Info{PID: 340, SID: 310, TTYNr: sessTTY, StartTime: 1340, ChainPIDs: []int{320, 310, 300, 1}}
	writeFakeProc(t, append(baseProcs(), fakeProc{pid: 340, ppid: 320, sid: 310, tty: sessTTY, argv: []string{"cotty", "ls"}}))
	b := hostBroker(t)
	b.mu.Lock()
	b.shared = true
	b.mu.Unlock()
	c := agentConnFor(b, inside, peer.AgentID{Label: "cotty 340"}, proto.AssuranceWeak)
	c.role = ""
	if e := b.hello(c, 1, proto.Hello{V: proto.Version, Role: proto.RoleInfo, Client: "cotty-ls"}); e == nil || e.Code != proto.ErrAgentHost {
		t.Fatalf("info from inside the session: want agent_host, got %v", e)
	}
	if b.hostCheck(0) {
		t.Fatal("an info connection from inside the session made it an agent host")
	}
	outside := peer.Info{PID: 600, SID: 600, ChainPIDs: []int{599, 1}}
	if e := b.agentScope(agentConnFor(b, outside, peer.AgentID{Label: "node 600"}, proto.AssuranceWeak)); e != nil {
		t.Fatalf("an agent outside lost the session after cotty ls ran in it: %v", e)
	}
	// The same process asking as an agent is one: the session hosts it.
	c2 := agentConnFor(b, inside, peer.AgentID{Label: "cotty 340"}, proto.AssuranceWeak)
	c2.role = ""
	if e := b.hello(c2, 2, proto.Hello{V: proto.Version, Role: proto.RoleAgent, Client: "probe"}); e == nil || e.Code != proto.ErrAgentHost {
		t.Fatalf("agent from inside the session: want agent_host, got %v", e)
	}
	if !b.hostCheck(0) {
		t.Fatal("an agent connection from inside the session did not make it a host")
	}
}

// TestHostScanOtherDevpts: a process in an agent cgroup whose terminal
// only has the session pts's number, from another devpts instance (a pty
// the agent opened in its own /dev/pts), does not make the session an
// agent host; on the session pts itself, or when its descriptors tell
// nothing, it does. /dev/null stands in for the pts.
func TestHostScanOtherDevpts(t *testing.T) {
	var null unix.Stat_t
	if unix.Stat("/dev/null", &null) != nil {
		t.Skip("no /dev/null")
	}
	nr := uint64(null.Rdev)
	agent := fakeProc{pid: 340, ppid: 1, sid: 340, tty: nr, argv: []string{"python3"}, cgroup: "/user.slice/cotty-agent-3.scope"}
	cases := map[string]struct {
		dev   uint64
		fd    bool
		want  bool
	}{
		"other devpts instance": {dev: uint64(null.Dev) + 1, fd: true, want: false},
		"the session pts":       {dev: uint64(null.Dev), fd: true, want: true},
		"nothing to tell":       {dev: uint64(null.Dev) + 1, fd: false, want: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			writeFakeProc(t, append(baseProcs(), agent))
			if c.fd {
				fd := filepath.Join(hostProcRoot, "340", "fd")
				if err := os.MkdirAll(fd, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", filepath.Join(fd, "0")); err != nil {
					t.Fatal(err)
				}
			}
			b := hostBroker(t)
			b.host.tty, b.host.ttyDev, b.host.ttyIno = nr, c.dev, uint64(null.Ino)
			if on, why := b.host.scan(); on != c.want {
				t.Fatalf("hosting %v (%s), want %v", on, why, c.want)
			}
		})
	}
}
