//go:build vmtest

package integration

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/x/vt"
	"github.com/creack/pty"

	"github.com/openbasalt/cotty/internal/proto"
)

// Shell integration (internal/shellint): the session's default shell gets
// cotty's hooks, the person's startup files still run, OSC 133 marks come
// out, and command lines typed in private mode stay out of the history.

// startPersonEnv is startPerson with extra environment for cotty (SHELL
// selects the session's shell).
func startPersonEnv(t *testing.T, env []string, args ...string) *person {
	t.Helper()
	cmd := exec.Command(cottyBin(t), args...)
	cmd.Env = append(append(os.Environ(), "TERM=xterm-256color"), env...)
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: outerRows, Cols: outerCols})
	if err != nil {
		t.Fatal(err)
	}
	p := &person{t: t, cmd: cmd, pty: f, emu: vt.NewSafeEmulator(outerCols, outerRows), done: make(chan struct{})}
	go func() { _, _ = io.Copy(f, p.emu) }()
	go func() {
		defer close(p.done)
		buf := make([]byte, 32<<10)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				p.mu.Lock()
				p.raw.Write(buf[:n])
				p.mu.Unlock()
				_, _ = p.emu.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
		_ = f.Close()
		_ = cmd.Wait()
	})
	return p
}

// newShellSession starts a shared session whose shell is the login shell
// named by SHELL (no command after --), so the integration is loaded.
func newShellSession(t *testing.T, shell string, env ...string) (*person, *agent, string) {
	t.Helper()
	name := "si" + marker("")[:8]
	p := startPersonEnv(t, append([]string{"SHELL=" + shell}, env...), "new", "--name", name, "--ai")
	a := dialAgent(t, name)
	p.waitScreen("cotty:"+name, 10*time.Second)
	t.Cleanup(func() { killSession(name) })
	return p, a, name
}

// withHomeFiles writes files in the test user's home for one test and
// puts back what was there.
func withHomeFiles(t *testing.T, files map[string]string) {
	t.Helper()
	home, _ := os.UserHomeDir()
	for name, content := range files {
		path := filepath.Join(home, name)
		old, err := os.ReadFile(path)
		existed := err == nil
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.WriteFile(path, old, 0o600)
			} else {
				_ = os.Remove(path)
			}
		})
	}
}

func sessionHistFile(name string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "cotty", "sessions", name, "history")
}

// waitIntegration waits until the shell reported OSC 133 marks.
func waitIntegration(t *testing.T, a *agent) proto.State {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var st proto.State
	for time.Now().Before(deadline) {
		st = a.state()
		if st.Shell.Integration && st.Shell.AtPrompt {
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no shell integration marks: %+v\n%s", st.Shell, a.screenText())
	return st
}

// run types a command as the person and waits for a marker it prints.
func (p *person) run(cmd, want string) {
	p.t.Helper()
	from := p.mark()
	p.typ(cmd + "\r")
	p.waitOutput(from, want, 5*time.Second)
	time.Sleep(200 * time.Millisecond)
}

func (p *person) setPrivate(t *testing.T, a *agent, on bool) {
	t.Helper()
	p.typ("\x1dp")
	deadline := time.Now().Add(3 * time.Second)
	for a.state().Private != on && time.Now().Before(deadline) {
		time.Sleep(30 * time.Millisecond)
	}
	if a.state().Private != on {
		t.Fatalf("private mode did not turn %v", on)
	}
}

// agentRun types a command as the agent and returns the screen once the
// shell is back at its prompt.
func agentRun(t *testing.T, a *agent, cmd, want string) string {
	t.Helper()
	waitQuiet(t, a)
	if err := a.call("type", map[string]any{"text": cmd, "enter": true}, nil); err != nil {
		t.Fatalf("agent type %q: %v", cmd, err)
	}
	a.waitScreen(want, 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	return a.all()
}

const bashProfile = "export COTTY_IT_PROFILE=p1\n[ -f ~/.bashrc ] && . ~/.bashrc\n"

// bashRC appends to the history file at every prompt, as many setups do;
// cotty's hook runs before it.
const bashRC = "export COTTY_IT_RC=r1\nshopt -s histappend\nPROMPT_COMMAND='history -a'\nPS1='~/w ❯ '\n"

// TestShellIntBashLoads: the person's login files run, the hooks print
// marks with exit codes, and cotty's own variables do not reach programs.
func TestShellIntBashLoads(t *testing.T) {
	withHomeFiles(t, map[string]string{".bash_profile": bashProfile, ".bashrc": bashRC})
	p, a, _ := newShellSession(t, "/bin/bash")
	waitIntegration(t, a)
	p.run("echo rc=$COTTY_IT_RC profile=$COTTY_IT_PROFILE env=${ENV-none} pc=${POSIXLY_CORRECT-none} login=$(shopt -q login_shell && echo y)",
		"rc=r1 profile=p1 env=none pc=none login=y")
	p.run("env | grep -c '^COTTY_SHELLINT_BIN=\\|^COTTY_BASH_' ; echo counted", "counted")
	if !strings.Contains(strings.Join(p.screen(), "\n"), "0\ncounted") {
		t.Errorf("cotty's variables reach programs:\n%s", strings.Join(p.screen(), "\n"))
	}
	p.run("false", "❯")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := a.state(); st.Shell.ExitCode != nil && *st.Shell.ExitCode == 1 && st.Shell.AtPrompt {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := a.state()
	if st.Shell.ExitCode == nil || *st.Shell.ExitCode != 1 || st.Shell.LastCommand != "false" {
		t.Fatalf("exit code / last command: %+v", st.Shell)
	}
	if st.Shell.LineEditor == nil || !*st.Shell.LineEditor {
		t.Errorf("line_editor at the prompt: %+v", st.Shell.LineEditor)
	}
}

// TestShellIntZshLoads: the same for zsh, through ZDOTDIR, which goes
// back to the person's value.
func TestShellIntZshLoads(t *testing.T) {
	withHomeFiles(t, map[string]string{
		".zshenv": "export COTTY_IT_ZENV=e1\n",
		".zshrc":  "export COTTY_IT_ZRC=z1\nPROMPT='%~ ❯ '\n",
	})
	p, a, _ := newShellSession(t, "/bin/zsh")
	waitIntegration(t, a)
	p.run("echo zenv=$COTTY_IT_ZENV zrc=$COTTY_IT_ZRC zdot=${ZDOTDIR-unset}", "zenv=e1 zrc=z1 zdot=unset")
	p.run("false", "❯")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := a.state(); st.Shell.ExitCode != nil && *st.Shell.ExitCode == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st := a.state(); st.Shell.ExitCode == nil || *st.Shell.ExitCode != 1 || st.Shell.LastCommand != "false" {
		t.Fatalf("exit code / last command: %+v", st.Shell)
	}
}

// TestShellIntOptOut: COTTY_SHELL_INTEGRATION=0 starts the shell as before.
func TestShellIntOptOut(t *testing.T) {
	withHomeFiles(t, map[string]string{".bash_profile": bashProfile, ".bashrc": bashRC})
	p, a, _ := newShellSession(t, "/bin/bash", "COTTY_SHELL_INTEGRATION=0")
	p.run("echo rc=$COTTY_IT_RC hooks=${__cotty_hooks-none}", "rc=r1 hooks=none")
	if st := a.state(); st.Shell.Integration {
		t.Fatalf("integration on despite the opt-out: %+v", st.Shell)
	}
}

// privateHistory runs the private mode history scenario: public, private,
// public command lines, then checks the shell's list (read by the agent)
// and the history file.
func privateHistory(t *testing.T, shell string, files map[string]string, listCmd string) {
	withHomeFiles(t, files)
	p, a, name := newShellSession(t, shell)
	waitIntegration(t, a)
	pub1, pub2, secret, secret2 := marker("PUBA"), marker("PUBB"), marker("SECRETA"), marker("SECRETB")
	p.run("echo "+pub1, pub1)
	p.setPrivate(t, a, true)
	p.run("export TOKEN="+secret+"; echo done-private", "done-private")
	// Typed in private mode, Enter after it ended (the command prints
	// nothing of it: its output would be public).
	p.typ(": " + secret2 + "; echo ran-$((6*7))")
	time.Sleep(200 * time.Millisecond)
	p.setPrivate(t, a, false)
	from := p.mark()
	p.typ("\r")
	p.waitOutput(from, "ran-42", 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	p.run("echo "+pub2, pub2)
	// Up at the prompt brings back the last public line.
	p.typ("\x1b[A")
	time.Sleep(300 * time.Millisecond)
	p.typ("\x1b[A")
	time.Sleep(300 * time.Millisecond)
	if scr := strings.Join(p.screen(), "\n"); strings.Contains(scr[strings.LastIndex(scr, "❯"):], "SECRET") {
		t.Errorf("Up recalled a private line:\n%s", scr)
	}
	p.typ("\x03")
	time.Sleep(300 * time.Millisecond)
	seen := agentRun(t, a, listCmd+"; echo listed-$((6*7))", "listed-42")
	for i, s := range []string{secret, secret2} {
		if strings.Contains(seen, s) {
			t.Errorf("the agent read private command line %d in the history", i+1)
		}
	}
	for _, s := range []string{pub1, pub2} {
		if !strings.Contains(seen, s) {
			t.Errorf("public command %s missing from the history the agent read", s)
		}
	}
	// The history file while the session runs, after the shell wrote its
	// list to it: the session's history file is removed when the session
	// ends (docs/broker.md, The session's shell).
	flush := "history -a"
	if strings.HasSuffix(shell, "zsh") {
		flush = "fc -AI"
	}
	p.run(flush+"; echo flushed-$((6*7))", "flushed-42")
	data, err := os.ReadFile(sessionHistFile(name))
	if err != nil {
		t.Fatalf("history file: %v", err)
	}
	p.typ("exit\r")
	p.waitExit(10 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sessionHistFile(name)); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(sessionHistFile(name)); err == nil {
		t.Errorf("the history file outlived the session")
	}
	for _, s := range []string{secret, secret2} {
		if strings.Contains(string(data), s) {
			t.Errorf("a private command line is in the history file:\n%s", data)
		}
	}
	for _, s := range []string{pub1, pub2} {
		if !strings.Contains(string(data), s) {
			t.Errorf("public command %s missing from the history file:\n%s", s, data)
		}
	}
	assertNoLeak(t, a, secret, secret2)
}

func TestShellIntBashPrivateHistory(t *testing.T) {
	privateHistory(t, "/bin/bash", map[string]string{".bash_profile": bashProfile, ".bashrc": bashRC}, "history")
}

// TestShellIntBashPrivateHistoryAppended: a DEBUG trap of the person's
// appends every line to HISTFILE before it runs; the hook removes the
// private line from the file afterwards.
func TestShellIntBashPrivateHistoryAppended(t *testing.T) {
	rc := "export COTTY_IT_RC=r1\nshopt -s histappend\nHISTTIMEFORMAT='%F %T '\ntrap 'history -a' DEBUG\nPS1='~/w ❯ '\n"
	privateHistory(t, "/bin/bash", map[string]string{".bash_profile": bashProfile, ".bashrc": rc}, "history")
}

func TestShellIntZshPrivateHistory(t *testing.T) {
	privateHistory(t, "/bin/zsh", map[string]string{
		".zshrc": "HISTSIZE=1000\nSAVEHIST=1000\nsetopt INC_APPEND_HISTORY\nPROMPT='%~ ❯ '\n",
	}, "fc -l 1")
}

// TestShellIntStatusLine: in private mode the status line says when the
// history is not covered: no integration, a nested shell.
func TestShellIntStatusLine(t *testing.T) {
	withHomeFiles(t, map[string]string{".bash_profile": bashProfile, ".bashrc": bashRC})
	const warn = "history not covered"

	p, a, _ := newShellSession(t, "/bin/bash")
	waitIntegration(t, a)
	p.setPrivate(t, a, true)
	p.waitScreen("PRIVATE", 3*time.Second)
	time.Sleep(300 * time.Millisecond)
	if sl := p.statusLine(); strings.Contains(sl, warn) {
		t.Errorf("integrated shell in front, status: %q", sl)
	}
	p.setPrivate(t, a, false)
	// A nested shell has no integration.
	p.run("bash --norc --noprofile", "")
	p.typ("PS1='nested$ '\r")
	time.Sleep(500 * time.Millisecond)
	p.setPrivate(t, a, true)
	p.waitScreen(warn, 3*time.Second)
	p.setPrivate(t, a, false)

	// No integration at all.
	p2, a2, _ := newSession(t, nil, "bash", "--norc", "--noprofile")
	p2.typ("PS1='$ '\r")
	time.Sleep(300 * time.Millisecond)
	p2.setPrivate(t, a2, true)
	p2.waitScreen("PRIVATE: screen hidden, history not covered", 3*time.Second)
}

// TestShellIntPromptAfterPrivate (finding C): the command typed after
// private mode ends at a prompt drawn during private mode is readable:
// the broker has the shell draw its prompt again.
func TestShellIntPromptAfterPrivate(t *testing.T) {
	for _, sh := range []struct {
		name  string
		path  string
		files map[string]string
	}{
		{"bash", "/bin/bash", map[string]string{".bash_profile": bashProfile, ".bashrc": bashRC}},
		{"bash-two-line-prompt", "/bin/bash", map[string]string{".bash_profile": bashProfile,
			".bashrc": "PS1=$'~/w on main\\n❯ '\n"}},
		{"zsh", "/bin/zsh", map[string]string{".zshrc": "PROMPT='%~ ❯ '\n"}},
	} {
		t.Run(sh.name, func(t *testing.T) {
			withHomeFiles(t, sh.files)
			p, a, name := newShellSession(t, sh.path)
			waitIntegration(t, a)
			secret := marker("SECRETC")
			p.setPrivate(t, a, true)
			p.run("echo "+secret, secret)
			p.setPrivate(t, a, false)
			time.Sleep(500 * time.Millisecond)
			// bash redraws after a one column PTY resize (broker.go,
			// redrawAfterPrivate): the person's terminal keeps one status
			// line, in its last row.
			if why := statusProblem(p.screen(), name); why != "" {
				t.Errorf("status line after the redraw: %s\n%s", why, strings.Join(p.screen(), "\n"))
			}
			after := marker("after")
			p.typ("echo " + after)
			a.waitScreen("echo "+after, 5*time.Second)
			if why := statusProblem(p.screen(), name); why != "" {
				t.Errorf("status line after typing: %s\n%s", why, strings.Join(p.screen(), "\n"))
			}
			if strings.Contains(a.screenText(), secret) {
				t.Fatalf("private output readable:\n%s", a.screenText())
			}
			p.typ("\x03")
			assertNoLeak(t, a, secret)
		})
	}
}
