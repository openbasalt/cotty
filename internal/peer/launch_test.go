package peer

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/openbasalt/cotty/internal/proto"
)

// fakeTask is one process of a fake /proc tree.
type fakeTask struct {
	pid, ppid int
	start     uint64
	exe       string
	argv      []string
	user, pns string
	mnt       string
	nspid     string // NSpid field
	nnp, secc int
}

func writeProc(t *testing.T, root string, tasks []fakeTask) {
	t.Helper()
	for _, k := range tasks {
		d := filepath.Join(root, strconv.Itoa(k.pid))
		if err := os.MkdirAll(filepath.Join(d, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(k.pid) + " (x) S " + strconv.Itoa(k.ppid) + " 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " +
			strconv.FormatUint(k.start, 10) + " 0 0"
		status := "Name:\tx\nNSpid:\t" + k.nspid + "\nNoNewPrivs:\t" + strconv.Itoa(k.nnp) + "\nSeccomp:\t" + strconv.Itoa(k.secc) + "\n"
		for name, body := range map[string]string{"stat": stat, "status": status, "cmdline": strings.Join(k.argv, "\x00") + "\x00"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for name, target := range map[string]string{"exe": k.exe, "ns/user": k.user, "ns/pid": k.pns, "ns/mnt": k.mnt} {
			if target != "" {
				if err := os.Symlink(target, filepath.Join(d, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// launchTree is a cotty agent run as the broker sees it: the launcher
// (outside), pid 1 of the agent's namespace (the init stage), the agent
// CLI and its MCP server, the peer.
func launchTree() []fakeTask {
	return []fakeTask{
		{pid: 700, ppid: 600, start: 100, exe: "/usr/bin/cotty", argv: []string{"/usr/bin/cotty", "agent", "--", "claude"},
			user: "user:[1]", pns: "pid:[2]", mnt: "mnt:[3]", nspid: "700", nnp: 0, secc: 0},
		{pid: 701, ppid: 700, start: 110, exe: "/usr/bin/cotty", argv: []string{"/proc/self/exe", InitStage},
			user: "user:[9]", pns: "pid:[9]", mnt: "mnt:[9]", nspid: "701\t1", nnp: 0, secc: 0},
		{pid: 702, ppid: 701, start: 120, exe: "/usr/bin/claude", argv: []string{"claude"},
			user: "user:[9]", pns: "pid:[9]", mnt: "mnt:[9]", nspid: "702\t2", nnp: 1, secc: 2},
		{pid: 703, ppid: 702, start: 130, exe: "/usr/bin/cotty", argv: []string{"cotty", "mcp"},
			user: "user:[9]", pns: "pid:[9]", mnt: "mnt:[9]", nspid: "703\t3", nnp: 1, secc: 2},
	}
}

func peerOf(k fakeTask) Info {
	return Info{UID: 1000, PID: k.pid, PPID: k.ppid, StartTime: k.start, UserNS: k.user, PidNS: k.pns,
		Cgroup: "/user.slice/cotty-agent-1.scope", ChainPIDs: []int{702, 701, 700, 600, 1}}
}

func useProc(t *testing.T, tasks []fakeTask) {
	t.Helper()
	root := t.TempDir()
	writeProc(t, root, tasks)
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

func TestLaunchVerified(t *testing.T) {
	tasks := launchTree()
	useProc(t, tasks)
	c := classifier()
	c.SeccompFilter = true
	in := peerOf(tasks[3])
	if why := c.verifyLaunch(in); why != "" {
		t.Fatalf("cotty agent run refused: %s", why)
	}
	if v := c.Classify(in); v.Person || v.Assurance != proto.AssuranceConfined {
		t.Errorf("no guard: %+v", v)
	}
	c.Guard = fakeGuard{tags: map[int]string{703: "agent:7"}}
	if v := c.Classify(in); v.Assurance != proto.AssuranceStrong {
		t.Errorf("guard and tag: %+v", v)
	}
	c.Guard = fakeGuard{}
	if v := c.Classify(in); v.Assurance != proto.AssuranceConfined {
		t.Errorf("guard without tag: %+v", v)
	}
}

func TestLaunchForgeries(t *testing.T) {
	cases := map[string]func(ts []fakeTask, in *Info, c *Classifier){
		// unshare -Upf: pid 1 of the namespace is not cotty's init stage.
		"unshare init": func(ts []fakeTask, _ *Info, _ *Classifier) {
			ts[1].exe, ts[1].argv = "/usr/bin/unshare", []string{"unshare", "-Upf", "cotty", "mcp"}
		},
		// The real binary run as init by another program, under a name.
		"init stage argv": func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].argv = []string{"cotty", "mcp"} },
		// A copy of cotty the user can write.
		"init exe copy": func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].exe = "/home/u/bin/cotty" },
		// nsenter into a real agent's namespaces from outside: the parent
		// is outside the namespace.
		"entered namespace": func(ts []fakeTask, in *Info, _ *Classifier) { in.ChainPIDs = []int{650, 600, 1} },
		// Entered and then orphaned (reparented to pid 1), but outside
		// the agent's mount view.
		"other mount view": func(ts []fakeTask, _ *Info, _ *Classifier) { ts[3].mnt = "mnt:[3]" },
		"no no_new_privs":  func(ts []fakeTask, _ *Info, _ *Classifier) { ts[3].nnp = 0 },
		"no seccomp":       func(ts []fakeTask, _ *Info, _ *Classifier) { ts[3].secc = 0 },
		"oldest not pid 1": func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].nspid = "701\t4" },
		"init user ns":     func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].user = "user:[8]" },
		"pid reused":       func(ts []fakeTask, in *Info, _ *Classifier) { in.StartTime = 999 },
		"init newer":       func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].start = 200 },
		"same namespaces": func(ts []fakeTask, in *Info, _ *Classifier) {
			in.UserNS, in.PidNS = "user:[1]", "pid:[2]"
		},
		"untrusted binary": func(ts []fakeTask, _ *Info, c *Classifier) { c.ExeTrusted, c.ExeReason = false, "test" },
		"init unreadable":  func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].exe = "" },
		// COT-4: without Landlock the agent is not confined.
		"no landlock": func(ts []fakeTask, _ *Info, c *Classifier) { c.LandlockABI = 0 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			ts := launchTree()
			c := classifier()
			c.SeccompFilter = true
			in := peerOf(ts[3])
			mut(ts, &in, c)
			useProc(t, ts)
			if why := c.verifyLaunch(in); why == "" {
				t.Fatal("verified")
			}
			c.Guard = fakeGuard{tags: map[int]string{703: "agent:7"}}
			if v := c.Classify(in); v.Person || v.Assurance != proto.AssuranceWeak {
				t.Errorf("not weak: %+v", v)
			}
		})
	}
}

// TestLaunchWeakKind: the kind says why an agent is weak, so the person is
// not told that an agent cotty agent started was not started with it.
func TestLaunchWeakKind(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(ts []fakeTask, in *Info, c *Classifier)
		want string
	}{
		"verified":         {func([]fakeTask, *Info, *Classifier) {}, ""},
		"untrusted broker": {func(_ []fakeTask, _ *Info, c *Classifier) { c.ExeTrusted, c.ExeReason = false, "test" }, proto.WeakUntrustedBinary},
		"init exe copy":    {func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].exe = "/home/u/bin/cotty" }, proto.WeakUntrustedBinary},
		"no landlock":      {func(_ []fakeTask, _ *Info, c *Classifier) { c.LandlockABI = 0 }, proto.WeakNoLandlock},
		"init unreadable":  {func(ts []fakeTask, _ *Info, _ *Classifier) { ts[1].exe = "" }, proto.WeakUnconfined},
		"no seccomp":       {func(ts []fakeTask, _ *Info, _ *Classifier) { ts[3].secc = 0 }, proto.WeakUnconfined},
		"unshare init": {func(ts []fakeTask, _ *Info, _ *Classifier) {
			ts[1].exe, ts[1].argv = "/usr/bin/unshare", []string{"unshare", "-Upf", "cotty", "mcp"}
		}, proto.WeakUnconfined},
		// An untrusted broker does not make a plain MCP server look like
		// a cotty agent run: what the kernel shows comes first.
		"untrusted broker, not cotty agent": {func(_ []fakeTask, in *Info, c *Classifier) {
			c.ExeTrusted, c.ExeReason = false, "test"
			in.UserNS, in.PidNS = "user:[1]", "pid:[2]"
		}, proto.WeakUnconfined},
	} {
		t.Run(name, func(t *testing.T) {
			ts := launchTree()
			c := classifier()
			c.SeccompFilter = true
			in := peerOf(ts[3])
			tc.mut(ts, &in, c)
			useProc(t, ts)
			v := c.Classify(in)
			if v.WeakKind != tc.want {
				t.Fatalf("kind %q, want %q (%s)", v.WeakKind, tc.want, v.AssuranceReason)
			}
			if (tc.want == "") != (v.Assurance != proto.AssuranceWeak) {
				t.Errorf("assurance %s with kind %q", v.Assurance, v.WeakKind)
			}
			if tc.want == proto.WeakUntrustedBinary && (v.Agent.Binding.Known || !strings.Contains(v.AssuranceReason, "does not trust")) {
				t.Errorf("untrusted binary: binding %+v, reason %q", v.Agent.Binding, v.AssuranceReason)
			}
		})
	}
}

// TestBoundAgent: the init stage of a cotty agent run is found from the
// kernel's view alone, with its binding; forgeries are not.
func TestBoundAgent(t *testing.T) {
	bound := func() []fakeTask {
		ts := launchTree()
		ts[1].argv = append([]string{"/proc/self/exe", InitStage}, InitArgs([]string{"work"}, false, "claude")...)
		return ts
	}
	useProc(t, bound())
	c := classifier()
	id, why := c.BoundAgent(701)
	if why != "" {
		t.Fatalf("real init stage refused: %s", why)
	}
	if id.Label != "claude 701" || id.InitPID != 701 || id.InitStart != 110 || !id.Binding.Allows("work") || id.Binding.Allows("other") {
		t.Errorf("identity: %+v", id)
	}
	for _, pid := range []int{700, 702, 703} {
		if _, why := c.BoundAgent(pid); why == "" {
			t.Errorf("pid %d taken for an init stage", pid)
		}
	}
	cases := map[string]func(ts []fakeTask, c *Classifier){
		// unshare -Upf --map-current-user cotty __cotty-confine-init by
		// a program of the user: the parent is not cotty agent.
		"parent not launcher": func(ts []fakeTask, _ *Classifier) {
			ts[0].exe, ts[0].argv = "/usr/bin/unshare", []string{"unshare", "-Upf", "cotty"}
		},
		"parent other cotty command": func(ts []fakeTask, _ *Classifier) { ts[0].argv = []string{"cotty", "mcp"} },
		"parent in other namespace":  func(ts []fakeTask, _ *Classifier) { ts[0].user = "user:[5]" },
		"init not pid 1":             func(ts []fakeTask, _ *Classifier) { ts[1].nspid = "701\t2" },
		"init in broker pidns":       func(ts []fakeTask, _ *Classifier) { ts[1].pns = "pid:[2]" },
		"init exe copy":              func(ts []fakeTask, _ *Classifier) { ts[1].exe = "/home/u/bin/cotty" },
		"init argv":                  func(ts []fakeTask, _ *Classifier) { ts[1].argv = []string{"cotty", "agent"} },
		"launcher younger":           func(ts []fakeTask, _ *Classifier) { ts[0].start = 200 },
		"untrusted binary":           func(_ []fakeTask, c *Classifier) { c.ExeTrusted = false },
		"no landlock":                func(_ []fakeTask, c *Classifier) { c.LandlockABI = 0 },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			ts := bound()
			c := classifier()
			mod(ts, c)
			useProc(t, ts)
			if id, why := c.BoundAgent(701); why == "" {
				t.Errorf("accepted: %+v", id)
			}
		})
	}
}
