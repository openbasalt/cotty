package attach

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openbasalt/cotty/internal/peer"
	"github.com/openbasalt/cotty/internal/proto"
)

// fakeBroker serves one connection: it asks for the reattach code, then
// answers the proof. honest computes the server proof with the code;
// clientPID overrides the client pid in its transcript (a relay sees
// another pid).
type fakeBroker struct {
	code      string
	honest    bool
	clientPID int
	// admitWithout, when set, admits the first hello at once, without a
	// challenge or a proof, as this admission kind (a forged listener,
	// review N1).
	admitWithout string
	// approval answers a hello with auth "approval": "admit" (admission
	// approval, no proof), "old" (an older broker: bad_request), "deny"
	// (approval_denied); "" treats it like any hello.
	approval string
	mu       sync.Mutex
	received []string
}

func (f *fakeBroker) serve(t *testing.T, ln net.Listener) {
	c, err := ln.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	salt := []byte("0123456789abcdef")
	var ch *proto.Challenge
	for {
		fr, err := proto.ReadFrame(c)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.received = append(f.received, string(fr.Payload))
		f.mu.Unlock()
		var req proto.Request
		_ = json.Unmarshal(fr.Payload, &req)
		var h proto.Hello
		_ = json.Unmarshal(req.Args, &h)
		if h.Auth == proto.AuthApproval && f.approval != "" {
			switch f.approval {
			case "admit":
				_ = proto.WriteJSON(c, proto.Response{ID: req.ID, OK: true,
					Result: proto.HelloResult{V: 1, Session: "s", Role: h.Role, Admission: proto.AuthApproval}})
			case "old":
				_ = proto.WriteJSON(c, proto.Response{ID: req.ID, Error: &proto.Error{Code: proto.ErrBadRequest, Message: `unknown auth "approval"`}})
			default:
				_ = proto.WriteJSON(c, proto.Response{ID: req.ID, Error: &proto.Error{Code: proto.ErrApprovalDenied}})
			}
			continue
		}
		if f.admitWithout != "" {
			_ = proto.WriteJSON(c, proto.Response{ID: req.ID, OK: true,
				Result: proto.HelloResult{V: 1, Session: "s", Role: h.Role, Admission: f.admitWithout}})
			continue
		}
		if h.Proof == "" {
			ch = &proto.Challenge{Kind: proto.AuthCode, Nonce: proto.NewNonce(), Salt: hex.EncodeToString(salt),
				Iterations: proto.CodeKDFIterations}
			_ = proto.WriteJSON(c, proto.Response{ID: req.ID, Error: &proto.Error{Code: proto.ErrCodeRequired, Challenge: ch}})
			continue
		}
		res := proto.HelloResult{V: 1, Session: "s", Role: h.Role, Admission: "code"}
		if f.honest {
			key := proto.CodeKey(f.code, salt, ch.Iterations)
			cpid := os.Getpid()
			if f.clientPID != 0 {
				cpid = f.clientPID
			}
			tr := proto.Transcript(ch.Kind, h.Role, "s", h.Nonce, ch.Nonce, cpid, os.Getpid())
			res.ServerProof = proto.Proof(key, proto.SideServer, tr)
		} else {
			res.ServerProof = strings.Repeat("ab", 32)
		}
		_ = proto.WriteJSON(c, proto.Response{ID: req.ID, OK: true, Result: res})
	}
}

func listenFake(t *testing.T, f *fakeBroker) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cotty")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o600)
	t.Cleanup(func() { _ = ln.Close() })
	go f.serve(t, ln)
	return sock
}

func noListenerCheck(t *testing.T) {
	old := listenerCheck
	listenerCheck = func(ConnectOptions, int, int) error { return nil }
	t.Cleanup(func() { listenerCheck = old })
}

func connectFake(sock string) error {
	cl, _, err := Connect(ConnectOptions{Socket: sock, Session: "s",
		Hello:      proto.Hello{Role: proto.RolePerson},
		PromptCode: func(CodePrompt) (string, error) { return "K7Q2M-9XWZT", nil }})
	if cl != nil {
		_ = cl.Close()
	}
	return err
}

// TestConnectFakeListener: a listener that does not know the code never
// sees it and is refused (review B3).
func TestConnectFakeListener(t *testing.T) {
	noListenerCheck(t)
	f := &fakeBroker{code: "K7Q2M-9XWZT"}
	err := connectFake(listenFake(t, f))
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("fake listener accepted: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.received {
		if strings.Contains(strings.ToUpper(r), "K7Q2M") || strings.Contains(r, "9XWZT") {
			t.Fatalf("the code reached the listener: %s", r)
		}
	}
}

// TestConnectRelay: a broker that saw another client pid (a relay in the
// middle) cannot produce the proof the client expects.
func TestConnectRelay(t *testing.T) {
	noListenerCheck(t)
	err := connectFake(listenFake(t, &fakeBroker{code: "K7Q2M-9XWZT", honest: true, clientPID: os.Getpid() + 1}))
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("relayed proof accepted: %v", err)
	}
}

func TestConnectHonest(t *testing.T) {
	noListenerCheck(t)
	if err := connectFake(listenFake(t, &fakeBroker{code: "k7q2m 9xwzt", honest: true})); err != nil {
		t.Fatalf("honest broker refused: %v", err)
	}
}

// TestConnectChecksSocket: the socket must sit in a private directory.
func TestConnectChecksSocket(t *testing.T) {
	noListenerCheck(t)
	sock := listenFake(t, &fakeBroker{code: "K7Q2M-9XWZT", honest: true})
	if err := os.Chmod(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := connectFake(sock); !errors.Is(err, ErrNotBroker) {
		t.Fatalf("open runtime directory accepted: %v", err)
	}
}

// TestCheckListenerSelf: the test process is not a broker (dumpable, not
// __broker), so the consistency checks refuse it.
func TestCheckListenerSelf(t *testing.T) {
	err := checkListener(ConnectOptions{BrokerPID: os.Getpid(), Socket: "/nonexistent/x.sock"}, os.Getpid(), os.Getuid())
	if err == nil {
		t.Fatal("the test process passed for a broker")
	}
	if err := checkListener(ConnectOptions{BrokerPID: 1, Socket: "/x.sock"}, os.Getpid(), os.Getuid()); err == nil ||
		!strings.Contains(err.Error(), "cotty new started") {
		t.Fatalf("pid mismatch: %v", err)
	}
	if err := checkListener(ConnectOptions{BrokerPID: os.Getpid()}, os.Getpid(), os.Getuid()+1); err == nil {
		t.Fatal("other uid accepted")
	}
}

// TestConnectForgedAdmission: a forged listener that admits the client at
// once, as if an attached person had approved or as a -dev-insecure
// broker, proves no secret: refused before the code is even asked for
// (review N1).
func TestConnectForgedAdmission(t *testing.T) {
	noListenerCheck(t)
	for _, kind := range []string{"approval", "insecure", "code", "code+approval", "creator"} {
		asked := false
		cl, _, err := Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: kind}), Session: "s",
			Hello: proto.Hello{Role: proto.RolePerson},
			PromptCode: func(CodePrompt) (string, error) {
				asked = true
				return "K7Q2M-9XWZT", nil
			}})
		if cl != nil {
			_ = cl.Close()
		}
		if !errors.Is(err, ErrNotBroker) {
			t.Errorf("%s admission without proof accepted: %v", kind, err)
		}
		if asked {
			t.Errorf("%s: the person was asked for the code by a listener that admitted without a challenge", kind)
		}
	}
}

// TestConnectInsecureOnlyWhenAsked: an insecure admission passes only when
// the client itself asked for insecure mode.
func TestConnectInsecureOnlyWhenAsked(t *testing.T) {
	noListenerCheck(t)
	cl, _, err := Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: "insecure"}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, Insecure: true})
	if err != nil {
		t.Fatalf("insecure broker refused in insecure mode: %v", err)
	}
	_ = cl.Close()
	// An "approval" stays refused even in insecure mode.
	_, _, err = Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: "approval"}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, Insecure: true})
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("approval without proof accepted in insecure mode: %v", err)
	}
}

// TestConnectCreatorNeedsProof: with a creator token, a success without
// the broker's proof is refused.
func TestConnectCreatorNeedsProof(t *testing.T) {
	noListenerCheck(t)
	_, _, err := Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: "creator"}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, CreatorToken: "00112233"})
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("creator admission without proof accepted: %v", err)
	}
}

type recordingVerifier struct {
	session string
	pid     int
	err     error
}

func (v *recordingVerifier) VerifyBroker(_ *net.UnixConn, session string, pid int) error {
	v.session, v.pid = session, pid
	return v.err
}

// TestConnectVerifierGetsSession: the guard is asked about this session's
// broker (by name), and its refusal stops the client.
func TestConnectVerifierGetsSession(t *testing.T) {
	noListenerCheck(t)
	v := &recordingVerifier{}
	cl, _, err := Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{code: "K7Q2M-9XWZT", honest: true}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, Verifier: v,
		PromptCode: func(CodePrompt) (string, error) { return "K7Q2M-9XWZT", nil }})
	if err != nil {
		t.Fatal(err)
	}
	_ = cl.Close()
	if v.session != "s" || v.pid != os.Getpid() {
		t.Fatalf("verifier asked about %q pid %d", v.session, v.pid)
	}
	v = &recordingVerifier{err: errors.New("not the registered broker of this session")}
	_, _, err = Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{code: "K7Q2M-9XWZT", honest: true}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, Verifier: v,
		PromptCode: func(CodePrompt) (string, error) { t.Error("code asked after the guard refused"); return "", nil }})
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("refused by the guard, yet: %v", err)
	}
}

// TestConnectDetached: a detached kill admission passes without a proof
// only when the client asked for one; when the broker asks for the code
// (a person is attached) the code is proven as usual.
func TestConnectDetached(t *testing.T) {
	noListenerCheck(t)
	cl, res, err := Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: proto.AuthDetached}), Session: "s",
		Hello: proto.Hello{Role: proto.RoleControl}, Detached: true,
		PromptCode: func(CodePrompt) (string, error) { t.Error("code asked on a detached admission"); return "", nil }})
	if err != nil || res.Admission != proto.AuthDetached {
		t.Fatalf("detached admission refused: %v", err)
	}
	_ = cl.Close()
	// Not asked for: refused like any admission without a proof.
	_, _, err = Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: proto.AuthDetached}), Session: "s",
		Hello: proto.Hello{Role: proto.RolePerson}, PromptCode: func(CodePrompt) (string, error) { return "K7Q2M-9XWZT", nil }})
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("detached admission accepted for an attach: %v", err)
	}
	// Asked for, but the listener claims another admission without proof.
	_, _, err = Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{admitWithout: "approval"}), Session: "s",
		Hello: proto.Hello{Role: proto.RoleControl}, Detached: true})
	if !errors.Is(err, ErrNotBroker) {
		t.Fatalf("approval without proof accepted on a detached kill: %v", err)
	}
	// A person is attached: the broker asks for the code, which is proven.
	asked := false
	cl, res, err = Connect(ConnectOptions{Socket: listenFake(t, &fakeBroker{code: "K7Q2M-9XWZT", honest: true}), Session: "s",
		Hello: proto.Hello{Role: proto.RoleControl}, Detached: true,
		PromptCode: func(CodePrompt) (string, error) { asked = true; return "K7Q2M-9XWZT", nil }})
	if err != nil || !asked || res.Admission != "code" {
		t.Fatalf("code path after a detached hello: asked %v, %+v, %v", asked, res, err)
	}
	_ = cl.Close()
}

// TestListenerOtherBinary: a session started by a cotty binary of another
// name says which binary to use, not only that the listener is not the
// broker.
func TestListenerOtherBinary(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"42/cmdline": "/usr/local/bin/cotty\x00__broker\x00-name\x00w\x00",
		"self/comm":  "cotty-test\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	err := looksLikeBroker(42, peer.Stat{Comm: "cotty"})
	if !errors.Is(err, ErrOtherBinary) || !strings.Contains(err.Error(), "run the same command with /usr/local/bin/cotty") ||
		!strings.Contains(err.Error(), `this is "cotty-test"`) {
		t.Fatalf("other binary: %v", err)
	}
	e := &otherBinaryError{err}
	if !errors.Is(e, ErrNotBroker) || !errors.Is(e, ErrOtherBinary) || strings.Contains(e.Error(), "not the session's broker") {
		t.Errorf("wrapped: %v", e)
	}
}

// TestConnectApproval: the attached person's approval alone admits a
// client only when the guard vouched for the listener (a Verifier) and
// the client asked for it; an older broker, or a refusal, falls back to
// the code; without the guard the client never asks, and a listener that
// claims an approval admission is refused (review N1).
func TestConnectApproval(t *testing.T) {
	noListenerCheck(t)
	const code = "K7Q2M-9XWZT"
	run := func(f *fakeBroker, v BrokerVerifier, approval bool) (proto.HelloResult, bool, error) {
		asked := false
		cl, res, err := Connect(ConnectOptions{Socket: listenFake(t, f), Session: "s",
			Hello: proto.Hello{Role: proto.RolePerson}, Verifier: v, Approval: approval,
			PromptCode: func(CodePrompt) (string, error) { asked = true; return code, nil }})
		if cl != nil {
			_ = cl.Close()
		}
		return res, asked, err
	}
	res, asked, err := run(&fakeBroker{code: code, honest: true, approval: "admit"}, &recordingVerifier{}, true)
	if err != nil || asked || res.Admission != proto.AuthApproval {
		t.Fatalf("guard and approval: %+v asked %v %v", res, asked, err)
	}
	for _, kind := range []string{"old", "deny"} {
		res, asked, err = run(&fakeBroker{code: code, honest: true, approval: kind}, &recordingVerifier{}, true)
		if err != nil || !asked || res.Admission != "code" {
			t.Fatalf("%s: want the code path, got %+v asked %v %v", kind, res, asked, err)
		}
	}
	// No guard: approval is never asked for.
	f := &fakeBroker{code: code, honest: true, approval: "admit"}
	res, asked, err = run(f, nil, true)
	if err != nil || !asked || res.Admission != "code" {
		t.Fatalf("no guard: %+v asked %v %v", res, asked, err)
	}
	f.mu.Lock()
	for _, m := range f.received {
		if strings.Contains(m, `"auth":"approval"`) {
			t.Fatalf("approval asked without the guard: %s", m)
		}
	}
	f.mu.Unlock()
	// A listener that claims an approval the client did not ask for.
	for _, v := range []BrokerVerifier{nil, &recordingVerifier{}} {
		if _, _, err := run(&fakeBroker{admitWithout: proto.AuthApproval}, v, false); !errors.Is(err, ErrNotBroker) {
			t.Fatalf("forged approval accepted (verifier %v): %v", v != nil, err)
		}
	}
}
