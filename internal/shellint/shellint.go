// Package shellint is cotty's shell integration: the bash and zsh hooks
// the session broker loads into the session shell (OSC 133 marks and the
// private mode history filter), the private state file that tells the
// hooks when private mode was on, and the history file scrub the bash
// hook calls. See docs/broker.md, Shell integration, and docs/security.md,
// Private mode and shell history.
package shellint

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

//go:embed scripts/bash.sh scripts/zshenv scripts/cotty.zsh
var scripts embed.FS

// EnvOptOut is the environment variable that turns the integration off
// for new sessions: COTTY_SHELL_INTEGRATION=0 (also "off", "no", "false").
const EnvOptOut = "COTTY_SHELL_INTEGRATION"

// StateFile is the name of the private state file in the session's state
// directory.
const StateFile = "private"

// Kind names a shell the integration supports.
type Kind string

// Supported shells.
const (
	Bash Kind = "bash"
	Zsh  Kind = "zsh"
)

// Disabled reports whether env turns the integration off.
func Disabled(env []string) bool {
	v, ok := lookup(env, EnvOptOut)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "off", "no", "false":
		return true
	}
	return false
}

// Detect tells which supported shell argv runs: the session's default
// shell (login, argv empty, shell the $SHELL path) or an explicit command
// that is only a bash or zsh binary with no arguments. Anything else
// (options, a script, another shell) is left alone.
func Detect(shell string, argv []string) (Kind, bool) {
	path := shell
	if len(argv) > 0 {
		if len(argv) != 1 {
			return "", false
		}
		path = argv[0]
	}
	switch filepath.Base(path) {
	case "bash":
		return Bash, true
	case "zsh":
		return Zsh, true
	}
	return "", false
}

// Launch is how the broker starts an integrated shell.
type Launch struct {
	// Args are the arguments after argv[0] (the broker keeps argv[0],
	// "-bash" for a login shell).
	Args []string
	// Env is the shell's environment.
	Env []string
}

// Prepare writes the hooks into stateDir/shell (mode 0700) and returns the
// arguments and environment that load them into a shell of the given
// kind. env is the environment the shell would get otherwise; bin is the
// cotty binary the bash hook calls to scrub HISTFILE. Whether bash reads
// the login files or ~/.bashrc follows from argv[0] ("-bash" is a login
// shell), which the broker sets.
func Prepare(kind Kind, stateDir, bin string, env []string) (Launch, error) {
	dir := filepath.Join(stateDir, "shell")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Launch{}, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return Launch{}, err
	}
	out := append([]string(nil), env...)
	switch kind {
	case Bash:
		file := filepath.Join(dir, "bash.sh")
		if err := writeScript(file, "scripts/bash.sh"); err != nil {
			return Launch{}, err
		}
		// bash --posix reads only the file ENV names; the hook gives back
		// the person's ENV and POSIXLY_CORRECT as they were.
		if v, ok := lookup(env, "ENV"); ok {
			out = with(out, "COTTY_BASH_ENV", v)
		}
		if _, ok := lookup(env, "POSIXLY_CORRECT"); ok {
			out = with(out, "COTTY_BASH_POSIXLY_CORRECT", "1")
		}
		out = with(out, "ENV", file)
		if bin != "" {
			out = with(out, "COTTY_SHELLINT_BIN", bin)
		}
		return Launch{Args: []string{"--posix"}, Env: out}, nil
	case Zsh:
		zdir := filepath.Join(dir, "zsh")
		if err := os.MkdirAll(zdir, 0o700); err != nil {
			return Launch{}, err
		}
		if err := writeScript(filepath.Join(zdir, ".zshenv"), "scripts/zshenv"); err != nil {
			return Launch{}, err
		}
		if err := writeScript(filepath.Join(zdir, "cotty.zsh"), "scripts/cotty.zsh"); err != nil {
			return Launch{}, err
		}
		if v, ok := lookup(env, "ZDOTDIR"); ok {
			out = with(out, "COTTY_ZSH_ZDOTDIR", v)
		}
		out = with(out, "ZDOTDIR", zdir)
		return Launch{Env: out}, nil
	}
	return Launch{}, fmt.Errorf("unsupported shell %q", kind)
}

func writeScript(path, name string) error {
	data, err := scripts.ReadFile(name)
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

// WriteState records the private state for the hooks: 2*switches when
// private mode is off, 2*switches+1 while it is on, where switches counts
// how often it was turned on. The value grows at every switch, so a hook
// that read it when one command line was accepted and again at the next
// knows whether private mode was on at any moment in between: the value
// changed, or it is odd. It tells nothing an agent's state does not
// (private mode is in it), and nothing about what was typed.
func WriteState(stateDir string, switches int64, on bool) error {
	v := switches * 2
	if on {
		v++
	}
	return writeAtomic(filepath.Join(stateDir, StateFile), []byte(strconv.FormatInt(v, 10)+"\n"))
}

// writeAtomic replaces path with data (mode 0600) through a rename, so a
// reader sees the old or the new content, never a part.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, 0o600)
	}
	if werr == nil {
		werr = os.Rename(name, path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}

func lookup(env []string, k string) (string, bool) {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], k+"="); ok {
			return v, true
		}
	}
	return "", false
}

func with(env []string, k, v string) []string {
	out := env[:0:0]
	for _, e := range env {
		if !strings.HasPrefix(e, k+"=") {
			out = append(out, e)
		}
	}
	return append(out, k+"="+v)
}
