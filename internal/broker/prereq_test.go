package broker

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// promptPerson attaches a person connection whose client shows attach
// requests in a prompt of its own; its frames stay in out.
func promptPerson(b *Broker) *conn {
	pc := &conn{b: b, role: proto.RolePerson, attachPrompt: true, out: make(chan outFrame, 64),
		done: make(chan struct{}), events: map[string]bool{}}
	b.mu.Lock()
	b.conns[pc] = true
	b.mu.Unlock()
	return pc
}

// personRequester is a connection the classifier took for a person at a
// terminal of its own.
func personRequester(pid int, tty uint64, sid int) *conn {
	c := testConn(pid, tty)
	c.info.SID = sid
	c.info.TTY = "pts/9"
	c.info.Exe = "/usr/bin/cotty"
	c.info.ChainPIDs = []int{pid - 1, 1}
	c.verdict.Person = true
	c.out = make(chan outFrame, 64)
	return c
}

// eventsIn returns the events queued on c, by name.
func eventsIn(t *testing.T, c *conn) map[string][]json.RawMessage {
	t.Helper()
	got := map[string][]json.RawMessage{}
	for {
		select {
		case f := <-c.out:
			var ev proto.RawResponse
			if json.Unmarshal(f.b, &ev) == nil && ev.Event != "" {
				got[ev.Event] = append(got[ev.Event], ev.Data)
			}
		default:
			return got
		}
	}
}

func waitEvent(t *testing.T, c *conn, name string) json.RawMessage {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case f := <-c.out:
			var ev proto.RawResponse
			if json.Unmarshal(f.b, &ev) == nil && ev.Event == name {
				return ev.Data
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("no %s event", name)
	return nil
}

func pendingKinds(b *Broker) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, r := range b.pendingAttach {
		out = append(out, r.info.Kind)
	}
	return out
}

// TestAskBeforeCodeAllow: a person attach without the code, while a
// person is attached whose client has the prompt, is shown to that
// person at once (kind "code", the challenge says so); a yes is sent to
// the requester, and its code proof then admits it without a second
// wait.
func TestAskBeforeCodeAllow(t *testing.T) {
	b := testBroker(t)
	pc := promptPerson(b)
	req := personRequester(os.Getpid(), 0x9a01, 777)
	_, perr := b.admit(req, proto.Hello{Role: proto.RolePerson, Auth: proto.AuthCode, Nonce: proto.NewNonce()})
	if perr == nil || perr.Code != proto.ErrCodeRequired || perr.Challenge == nil || !perr.Challenge.Asked {
		t.Fatalf("want code_required with Asked, got %+v", perr)
	}
	if k := pendingKinds(b); len(k) != 1 || k[0] != proto.AttachKindCode {
		t.Fatalf("pending requests %v", k)
	}
	var ar proto.AttachRequest
	if err := json.Unmarshal(waitEvent(t, pc, proto.EventAttachRequest), &ar); err != nil || ar.Kind != proto.AttachKindCode ||
		ar.ID != perr.Challenge.Request || ar.TTY != "pts/9" {
		t.Fatalf("attach_request event %+v (%v)", ar, err)
	}
	// Asking again on the same connection (a wrong code) keeps the one
	// request.
	_, perr2 := b.admit(req, proto.Hello{Role: proto.RolePerson, Auth: proto.AuthCode, Nonce: proto.NewNonce()})
	if perr2 == nil || !perr2.Challenge.Asked || perr2.Challenge.Request != ar.ID || len(pendingKinds(b)) != 1 {
		t.Fatalf("second challenge %+v, pending %v", perr2, pendingKinds(b))
	}
	b.mu.Lock()
	r := b.pendingAttach[ar.ID]
	b.mu.Unlock()
	b.answerPreRequest(r, true)
	var ans struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(waitEvent(t, req, proto.EventAttachAnswer), &ans); err != nil || !ans.Accepted {
		t.Fatalf("answer to the requester: %+v %v", ans, err)
	}
	if len(pendingKinds(b)) != 0 {
		t.Fatal("an answered request stays listed")
	}
	h, _, _ := prove(t, b, req, proto.AuthCode, b.code, perr2.Challenge)
	done := make(chan struct{})
	var adm admission
	go func() {
		adm, perr = b.admit(req, h)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("an allowed requester waited for a second approval")
	}
	if perr != nil || adm.how != "code+approval" || adm.serverProof == "" {
		t.Fatalf("admission %+v, %+v", adm, perr)
	}
}

// TestAskBeforeCodeDeny: a no closes the requester's connection, keeps
// its terminal from asking again for approvalBackoff, and the code alone
// does not get it in afterwards.
func TestAskBeforeCodeDeny(t *testing.T) {
	b := testBroker(t)
	promptPerson(b)
	req := personRequester(os.Getpid(), 0x9a02, 778)
	_, perr := b.admit(req, proto.Hello{Role: proto.RolePerson})
	if perr == nil || !perr.Challenge.Asked {
		t.Fatalf("not asked: %+v", perr)
	}
	b.mu.Lock()
	r := b.pendingAttach[perr.Challenge.Request]
	b.mu.Unlock()
	b.answerPreRequest(r, false)
	var ans struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(waitEvent(t, req, proto.EventAttachAnswer), &ans); err != nil || ans.Accepted {
		t.Fatalf("answer: %+v %v", ans, err)
	}
	h, _, _ := prove(t, b, req, proto.AuthCode, b.code, perr.Challenge)
	if _, perr := b.admit(req, h); perr == nil || perr.Code != proto.ErrApprovalDenied {
		t.Fatalf("refused requester with the code: %+v", perr)
	}
	// The same terminal is not asked again meanwhile.
	again := personRequester(os.Getpid(), 0x9a02, 778)
	if _, perr := b.admit(again, proto.Hello{Role: proto.RolePerson}); perr == nil || perr.Challenge.Asked {
		t.Fatalf("refused terminal asked again: %+v", perr)
	}
}

// TestAskBeforeCodeConverted: a request nobody answered becomes an
// ordinary one when the code is proven, and the answer then admits.
func TestAskBeforeCodeConverted(t *testing.T) {
	b := testBroker(t)
	pc := promptPerson(b)
	req := personRequester(os.Getpid(), 0x9a03, 779)
	_, perr := b.admit(req, proto.Hello{Role: proto.RolePerson})
	id := perr.Challenge.Request
	h, _, _ := prove(t, b, req, proto.AuthCode, b.code, perr.Challenge)
	res := make(chan *proto.Error, 1)
	go func() {
		_, perr := b.admit(req, h)
		res <- perr
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if k := pendingKinds(b); len(k) == 1 && k[0] == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("request not converted: %v", pendingKinds(b))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Announced again with its new kind, same id.
	for {
		var ar proto.AttachRequest
		if err := json.Unmarshal(waitEvent(t, pc, proto.EventAttachRequest), &ar); err == nil && ar.ID == id && ar.Kind == "" {
			break
		}
	}
	b.mu.Lock()
	r := b.pendingAttach[id]
	b.mu.Unlock()
	b.answerPreRequest(r, true) // the op handler's path for a converted request
	select {
	case perr := <-res:
		if perr != nil {
			t.Fatalf("allowed: %+v", perr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the answer did not reach the converted request")
	}
}

// TestAskBeforeCodeNotRaised: no request before the code without a
// prompt-capable attached client, for a peer that is not a person, from
// under an agent connected to the session, or while another such request
// waits.
func TestAskBeforeCodeNotRaised(t *testing.T) {
	b := testBroker(t)
	withPerson(b) // an older client: no prompt
	req := personRequester(os.Getpid(), 0x9a04, 780)
	if _, perr := b.admit(req, proto.Hello{Role: proto.RolePerson}); perr == nil || perr.Challenge.Asked {
		t.Fatalf("asked an older client: %+v", perr)
	}
	promptPerson(b)
	notPerson := personRequester(os.Getpid(), 0x9a05, 781)
	notPerson.verdict.Person = false
	if _, perr := b.admit(notPerson, proto.Hello{Role: proto.RolePerson}); perr.Challenge.Asked {
		t.Fatal("asked for a peer that is not a person")
	}
	noTTY := personRequester(os.Getpid(), 0, 782)
	if _, perr := b.admit(noTTY, proto.Hello{Role: proto.RolePerson}); perr.Challenge.Asked {
		t.Fatal("asked for a peer without a terminal")
	}
	// An agent CLI (pid 5000) runs `cotty mcp` (pid 5001, connected) and,
	// from a tool call, `script -c 'cotty attach'` (pid 5003 under 5002).
	agent := &conn{b: b, role: proto.RoleAgent, info: peer.Info{PID: 5001, ChainPIDs: []int{5000, 1}},
		out: make(chan outFrame, 8), done: make(chan struct{}), events: map[string]bool{}}
	b.mu.Lock()
	b.conns[agent] = true
	b.mu.Unlock()
	underAgent := personRequester(5003, 0x9a06, 5002)
	underAgent.info.ChainPIDs = []int{5002, 5000, 1}
	if _, perr := b.admit(underAgent, proto.Hello{Role: proto.RolePerson}); perr.Challenge.Asked {
		t.Fatal("asked for an attach started under an agent")
	}
	b.mu.Lock()
	delete(b.conns, agent)
	b.mu.Unlock()
	control := personRequester(os.Getpid(), 0x9a07, 783)
	if _, perr := b.admit(control, proto.Hello{Role: proto.RoleControl}); perr.Challenge.Asked {
		t.Fatal("asked for a control connection")
	}
	first := personRequester(os.Getpid(), 0x9a08, 784)
	if _, perr := b.admit(first, proto.Hello{Role: proto.RolePerson}); !perr.Challenge.Asked {
		t.Fatal("first person request not asked")
	}
	second := personRequester(os.Getpid(), 0x9a09, 785)
	if _, perr := b.admit(second, proto.Hello{Role: proto.RolePerson}); perr.Challenge.Asked {
		t.Fatal("a second request before the code was raised while one waits")
	}
	// A request before the code never keeps a code holder out: the
	// ordinary slot is free.
	if n := b.pendingOfKindLocked(""); n != 0 {
		t.Fatalf("code-proven slot taken: %d", n)
	}
}

// TestAskBeforeCodeRequesterGone: the request goes when its requester
// hangs up.
func TestAskBeforeCodeRequesterGone(t *testing.T) {
	b := testBroker(t)
	promptPerson(b)
	req := personRequester(os.Getpid(), 0x9a0a, 786)
	if _, perr := b.admit(req, proto.Hello{Role: proto.RolePerson}); !perr.Challenge.Asked {
		t.Fatal("not asked")
	}
	close(req.done)
	deadline := time.Now().Add(2 * time.Second)
	for len(pendingKinds(b)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("request kept after its requester left")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// loadedGuard is a guard that is loaded and tags nobody.
type loadedGuard struct{}

func (loadedGuard) Loaded() bool            { return true }
func (loadedGuard) Tag(int) (string, error) { return "", nil }

// TestAdmitApprovalNeedsGuard: an approval admission without the code
// exists only while the guard keeps this broker's socket (and vouches
// for it to the client); otherwise the code is asked for.
func TestAdmitApprovalNeedsGuard(t *testing.T) {
	b := testBroker(t)
	promptPerson(b)
	req := personRequester(os.Getpid(), 0x9a0b, 787)
	_, perr := b.admit(req, proto.Hello{Role: proto.RolePerson, Auth: proto.AuthApproval, Nonce: proto.NewNonce()})
	if perr == nil || perr.Code != proto.ErrCodeRequired || perr.Challenge == nil || perr.Challenge.Kind != proto.AuthCode {
		t.Fatalf("without the guard: want a code challenge, got %+v", perr)
	}
	if !perr.Challenge.Asked {
		t.Fatal("the attached person was not asked (code kind) on the fallback")
	}
	if k := pendingKinds(b); len(k) != 1 || k[0] != proto.AttachKindCode {
		t.Fatalf("pending %v", k)
	}
}

func TestAdmitApprovalWithGuard(t *testing.T) {
	for _, accept := range []bool{true, false} {
		b := testBroker(t)
		b.cfg.Guard = loadedGuard{}
		b.socketClaimed = true
		pc := promptPerson(b)
		req := personRequester(os.Getpid(), 0x9a0c, 788)
		srv, cli := socketPair(t)
		req.c = srv
		res := make(chan admission, 1)
		errs := make(chan *proto.Error, 1)
		go func() {
			adm, perr := b.admit(req, proto.Hello{Role: proto.RolePerson, Auth: proto.AuthApproval, Nonce: proto.NewNonce()})
			res <- adm
			errs <- perr
		}()
		var ar proto.AttachRequest
		if err := json.Unmarshal(waitEvent(t, pc, proto.EventAttachRequest), &ar); err != nil || ar.Kind != proto.AttachKindApproval {
			t.Fatalf("request %+v %v", ar, err)
		}
		b.mu.Lock()
		r := b.pendingAttach[ar.ID]
		b.mu.Unlock()
		select {
		case r.ch <- accept:
		default:
		}
		adm, perr := <-res, <-errs
		switch {
		case accept && (perr != nil || adm.how != proto.AuthApproval || adm.serverProof != ""):
			t.Fatalf("allowed: %+v %+v", adm, perr)
		case !accept && (perr == nil || perr.Code != proto.ErrApprovalDenied):
			t.Fatalf("refused: %+v %+v", adm, perr)
		}
		_ = cli.Close()
		// No code was spent either way.
		if b.codeSpent {
			t.Fatal("approval admission spent the code")
		}
	}
	// Nobody attached: the code.
	b := testBroker(t)
	b.cfg.Guard = loadedGuard{}
	b.socketClaimed = true
	req := personRequester(os.Getpid(), 0x9a0d, 789)
	if _, perr := b.admit(req, proto.Hello{Role: proto.RolePerson, Auth: proto.AuthApproval, Nonce: proto.NewNonce()}); perr == nil ||
		perr.Code != proto.ErrCodeRequired || !strings.Contains(perr.Message, "reattach code") {
		t.Fatalf("detached session: %+v", perr)
	}
}

// TestPtsOfProcess: a descriptor is matched by the file it is open on
// (device and inode), not by its device number alone, which another
// devpts instance repeats. /dev/null and /dev/zero stand in for ptys.
func TestPtsOfProcess(t *testing.T) {
	var null, zero syscall.Stat_t
	if syscall.Stat("/dev/null", &null) != nil || syscall.Stat("/dev/zero", &zero) != nil {
		t.Skip("no /dev/null or /dev/zero")
	}
	proc := t.TempDir()
	fd := proc + "/4242/fd"
	if err := os.MkdirAll(fd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", fd+"/0"); err != nil {
		t.Fatal(err)
	}
	rdev := uint64(null.Rdev)
	if got := ptsOfProcess(proc, 4242, rdev, uint64(null.Dev), uint64(null.Ino)); got != ptsSession {
		t.Errorf("the same file: %v, want session", got)
	}
	// The same device number on another file (another devpts instance).
	if got := ptsOfProcess(proc, 4242, rdev, uint64(null.Dev)+1, uint64(null.Ino)); got != ptsOther {
		t.Errorf("same number, other superblock: %v, want other", got)
	}
	if got := ptsOfProcess(proc, 4242, rdev, uint64(null.Dev), uint64(null.Ino)+1); got != ptsOther {
		t.Errorf("same number, other inode: %v, want other", got)
	}
	if got := ptsOfProcess(proc, 4242, uint64(zero.Rdev), uint64(zero.Dev), uint64(zero.Ino)); got != ptsUnknown {
		t.Errorf("no descriptor with that number: %v, want unknown", got)
	}
	if got := ptsOfProcess(proc, 999999, rdev, uint64(null.Dev), uint64(null.Ino)); got != ptsUnknown {
		t.Errorf("unreadable process: %v, want unknown", got)
	}
	// The session pts among the descriptors wins over another instance's.
	if err := os.Symlink("/dev/null", fd+"/1"); err != nil {
		t.Fatal(err)
	}
	b := testBroker(t)
	b.ptsRdev, b.ptsDev, b.ptsIno = rdev, uint64(null.Dev), uint64(null.Ino)
	old := procRoot
	procRoot = proc
	defer func() { procRoot = old }()
	if !b.ctlTTYIsSession(4242, 0) {
		t.Error("a peer on the session pts not recognised")
	}
	b.ptsDev++
	if b.ctlTTYIsSession(4242, 0) {
		t.Error("a peer on another instance's pts of the same number taken for the session's")
	}
	// Nothing to go on: fail closed (taken for the session's terminal).
	if !b.ctlTTYIsSession(999999, 0) {
		t.Error("an unreadable peer not failed closed")
	}
}

// TestDescribeProgramRoot (issue #21): the description says whether the
// process runs with effective uid 0.
func TestDescribeProgramRoot(t *testing.T) {
	p := describeProgram(os.Getpid(), os.Getuid())
	if p == nil || p.Root != (os.Geteuid() == 0) {
		t.Fatalf("describeProgram(self): %+v, euid %d", p, os.Geteuid())
	}
}
