package peer

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/openbasalt/cotty/internal/proto"
)

// InitStage is the hidden subcommand of the cotty binary that runs as pid
// 1 of a confined agent's pid namespace (confine.StageInit; a test keeps
// the two equal).
const InitStage = "__cotty-confine-init"

// verifyLaunch reports whether an agent peer runs inside a confinement
// that the cotty binary itself built (`cotty agent`), from what the
// kernel shows about it. It returns "" when it does, else why not.
//
// Review COT-2: being in a user namespace of its own, in a cgroup named
// cotty-agent*, or tagged by the guard proves nothing, since any process
// can give itself each of those (`unshare -U`, a cgroup it creates in its
// delegated subtree, the guard's tag-self). What a process cannot give
// itself is a pid namespace whose pid 1 is the cotty binary the broker
// trusts (root-owned, not replaceable by the user) running the init
// stage: that binary builds the agent's mount view, drops every
// capability and starts the agent with no_new_privs, seccomp and
// Landlock. The peer must be in that namespace and in its mount view,
// with no_new_privs and a seccomp filter in place.
//
// Not covered, and documented (docs/security.md, Assurance levels): this
// describes the process that connected, the agent's MCP server, not what
// talks to it over its stdio. A program that already runs with all of the
// person's rights can start a confined MCP server for itself (`cotty agent
// -- cotty mcp`), or feed the init stage a plan of its own, and is then
// reported confined.
func (c *Classifier) verifyLaunch(in Info) string {
	why, _, _, _ := c.checkLaunch(in)
	return why
}

// checkLaunch is verifyLaunch that also returns why in one word (a
// proto.Weak* kind, "" when the launch checks out) and, for a peer that
// runs in a confinement cotty built, the pid of its init stage as the
// broker sees it and what was read of that process (its argv carries the
// agent's binding, binding.go).
func (c *Classifier) checkLaunch(in Info) (string, string, int, task) {
	var none task
	// What the kernel shows is checked first, so a peer that was not
	// started with cotty agent is reported as such whatever the binary;
	// whether the broker can believe the launch comes last.
	if in.PID <= 0 {
		return "its pid is not visible from the session, so its confinement cannot be checked", proto.WeakUnconfined, 0, none
	}
	if in.UserNS == "" || in.PidNS == "" || in.UserNS == c.SelfUserNS || in.PidNS == c.SelfPidNS {
		return "not in a user and pid namespace of its own", proto.WeakUnconfined, 0, none
	}
	self, err := readTask(in.PID)
	if err != nil {
		return "cannot read its process: " + err.Error(), proto.WeakUnconfined, 0, none
	}
	if self.stat.StartTime != in.StartTime {
		return "the process exited during classification", proto.WeakUnconfined, 0, none
	}
	if self.noNewPrivs != 1 {
		return "no_new_privs is not set", proto.WeakUnconfined, 0, none
	}
	if c.SeccompFilter && self.seccomp != 2 {
		return "no seccomp filter", proto.WeakUnconfined, 0, none
	}
	// pid 1 of the peer's pid namespace: the last ancestor in it.
	initPID := 0
	for _, p := range in.ChainPIDs {
		ns, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(p), "ns", "pid"))
		if err != nil {
			return fmt.Sprintf("cannot read the pid namespace of its ancestor %d: %v", p, err), proto.WeakUnconfined, 0, none
		}
		if ns != in.PidNS {
			break
		}
		initPID = p
	}
	if initPID == 0 {
		return "its parent is outside its pid namespace (the namespace was entered from outside)", proto.WeakUnconfined, 0, none
	}
	init, err := readTask(initPID)
	if err != nil {
		return fmt.Sprintf("cannot read pid 1 of its namespace (%d): %v", initPID, err), proto.WeakUnconfined, 0, none
	}
	switch {
	case init.nsPID != 1:
		return fmt.Sprintf("its oldest ancestor in its pid namespace (%d) is not that namespace's pid 1", initPID), proto.WeakUnconfined, 0, none
	case len(init.argv) < 2 || init.argv[1] != InitStage:
		return "pid 1 of its namespace is not cotty agent's init stage", proto.WeakUnconfined, 0, none
	case init.userNS != in.UserNS:
		return "pid 1 of its namespace is in another user namespace", proto.WeakUnconfined, 0, none
	case init.mntNS == "" || init.mntNS != self.mntNS:
		return "not in the mount view cotty agent built", proto.WeakUnconfined, 0, none
	case init.stat.StartTime > in.StartTime:
		return "pid 1 of its namespace started after it (pid reused)", proto.WeakUnconfined, 0, none
	}
	// The ancestor read above is still the one in the chain (no pid
	// reuse between the reads).
	if st, err := ReadStat(initPID); err != nil || st.StartTime != init.stat.StartTime {
		return "pid 1 of its namespace exited during classification", proto.WeakUnconfined, 0, none
	}
	switch {
	case !c.ExeTrusted:
		return "the cotty binary can be replaced by the user (" + c.ExeReason + "), so a confinement it reports proves nothing",
			proto.WeakUntrustedBinary, 0, none
	case init.exe == "":
		return fmt.Sprintf("cannot read the executable of pid 1 of its namespace (%d)", initPID), proto.WeakUnconfined, 0, none
	case init.exe != c.SelfExe:
		// Most often cotty agent run from another copy of cotty (a build
		// in the user's home): the broker trusts only its own binary, so
		// what that copy reports proves nothing to it.
		return fmt.Sprintf("pid 1 of its namespace runs %q, not the cotty binary %q", init.exe, c.SelfExe),
			proto.WeakUntrustedBinary, 0, none
	case c.LandlockABI <= 0:
		return "the kernel has no Landlock, so cotty agent cannot restrict the agent's files", proto.WeakNoLandlock, 0, none
	}
	return "", "", initPID, init
}

// BoundAgent reports whether pid is the init stage of a `cotty agent` run
// whose binding this broker can trust, and returns the agent's identity:
// its label, its binding and its init stage (the same AgentID a
// connection from that agent gets, so the two can be matched). It returns
// "" when it is, else why not.
//
// This is how a session learns about an agent bound to it before the
// agent's MCP server connects (it connects lazily and may drop when
// idle). The broker reads it from the kernel's view of the process, the
// same view verifyLaunch uses for a connected agent, so neither the
// agent nor any other process tells the broker anything:
//
//   - pid is pid 1 of a pid namespace of its own, in a user namespace
//     other than the broker's, and runs the broker's own binary, which
//     must be trusted (root-owned, not writable by the user), with the
//     init stage as its first argument; its binding is in that argv
//     (binding.go), which the agent cannot change;
//   - its parent is `cotty agent` itself, the launcher: the same trusted
//     binary, in the broker's own user and pid namespaces, started before
//     it. When the launcher ends, the init stage gets SIGKILL (Pdeathsig)
//     and the agent's pid namespace ends with it;
//   - the kernel has Landlock: without it cotty agent's agents are weak,
//     and the broker enforces no binding for them.
//
// A confined agent cannot make such a process (seccomp refuses new user
// and pid namespaces; inside its namespace pid 1 is taken) nor hide or
// change its own (it cannot see, signal or trace the launcher or the init
// stage). A program with all the person's rights can start `cotty agent
// --session NAME` for real; it is then counted, as it should be, since
// that agent may connect.
func (c *Classifier) BoundAgent(pid int) (AgentID, string) {
	var none AgentID
	if !c.ExeTrusted {
		return none, "the cotty binary can be replaced by the user (" + c.ExeReason + ")"
	}
	if c.LandlockABI <= 0 {
		return none, "the kernel has no Landlock, so agents of cotty agent are weak"
	}
	init, err := readTask(pid)
	switch {
	case err != nil:
		return none, err.Error()
	case len(init.argv) < 2 || init.argv[1] != InitStage:
		return none, "not cotty agent's init stage"
	case init.stat.State == "Z" || init.stat.State == "X":
		return none, "exited"
	case init.nsPID != 1:
		return none, "not pid 1 of its pid namespace"
	case init.userNS == "" || init.userNS == c.SelfUserNS || init.pidNS == "" || init.pidNS == c.SelfPidNS:
		return none, "not in namespaces of its own"
	case init.exe == "" || init.exe != c.SelfExe:
		return none, fmt.Sprintf("runs %q, not the cotty binary %q", init.exe, c.SelfExe)
	}
	launcher, err := readTask(init.stat.PPID)
	switch {
	case err != nil:
		return none, "its launcher: " + err.Error()
	case launcher.exe != c.SelfExe || len(launcher.argv) < 2 || launcher.argv[1] != "agent":
		return none, "its parent is not cotty agent"
	case launcher.userNS != c.SelfUserNS || launcher.pidNS != c.SelfPidNS:
		return none, "its launcher is not in the broker's namespaces"
	case launcher.stat.StartTime > init.stat.StartTime:
		return none, "its launcher started after it (pid reused)"
	}
	// Still the same process (no pid reuse between the reads).
	if st, err := ReadStat(pid); err != nil || st.StartTime != init.stat.StartTime || st.PPID != init.stat.PPID {
		return none, "exited during the check"
	}
	b, label := ParseInitArgs(init.argv)
	return AgentID{Label: label + " " + strconv.Itoa(pid), Binding: b, InitPID: pid, InitStart: init.stat.StartTime}, ""
}

// task is what verifyLaunch reads about one process.
type task struct {
	stat       Stat
	exe        string
	argv       []string
	userNS     string
	pidNS      string
	mntNS      string
	nsPID      int // pid in the innermost pid namespace (NSpid's last field)
	noNewPrivs int
	seccomp    int
}

func readTask(pid int) (task, error) {
	var t task
	p := filepath.Join(procRoot, strconv.Itoa(pid))
	st, err := ReadStat(pid)
	if err != nil {
		return t, err
	}
	t.stat = st
	if exe, err := os.Readlink(filepath.Join(p, "exe")); err == nil {
		t.exe = strings.TrimSuffix(exe, " (deleted)")
	}
	if b, err := os.ReadFile(filepath.Join(p, "cmdline")); err == nil {
		t.argv = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	t.userNS, _ = os.Readlink(filepath.Join(p, "ns", "user"))
	t.pidNS, _ = os.Readlink(filepath.Join(p, "ns", "pid"))
	t.mntNS, _ = os.Readlink(filepath.Join(p, "ns", "mnt"))
	b, err := os.ReadFile(filepath.Join(p, "status"))
	if err != nil {
		return t, err
	}
	t.nsPID, t.noNewPrivs, t.seccomp = -1, -1, -1
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		switch k {
		case "NSpid":
			t.nsPID, _ = strconv.Atoi(f[len(f)-1])
		case "NoNewPrivs":
			t.noNewPrivs, _ = strconv.Atoi(f[0])
		case "Seccomp":
			t.seccomp, _ = strconv.Atoi(f[0])
		}
	}
	return t, nil
}
