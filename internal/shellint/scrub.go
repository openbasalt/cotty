package shellint

import (
	"bytes"
	"os"
	"path/filepath"
	"time"
)

// scrubWindow is how many lines at the end of a history file are searched
// for the entry: one appended after its command line was accepted is near
// the end, even when other shells appended a few lines after it.
const scrubWindow = 64

// ScrubHistory removes the last occurrence of entry from the bash history
// file at path, when the file was written at or after since (the moment
// the command line was accepted; zero skips the check) and the entry is
// among the last lines. A timestamp line (`#` and digits, written when
// HISTTIMEFORMAT is set) right before it goes too. It reports whether
// something was removed. The file is replaced through a rename in its own
// directory (symbolic links are followed), keeping its mode.
//
// The bash hook calls it (cotty __shellint scrub-history) for a command
// line typed in private mode, after removing the line from the shell's
// own list, in case something (a `history -a` in a hook of yours that ran
// first) already appended it.
func ScrubHistory(path, entry string, since time.Time) (bool, error) {
	if entry == "" {
		return false, nil
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return false, err
	}
	// File times have a coarser grain than the clock; allow a second.
	if !since.IsZero() && fi.ModTime().Before(since.Add(-time.Second)) {
		return false, nil
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return false, err
	}
	out, ok := scrubLines(data, entry)
	if !ok {
		return false, nil
	}
	if err := replaceFile(real, out, fi.Mode().Perm()); err != nil {
		return false, err
	}
	return true, nil
}

// scrubLines removes the last occurrence of entry's lines from the last
// scrubWindow lines of data, with the timestamp line before it.
func scrubLines(data []byte, entry string) ([]byte, bool) {
	want := bytes.Split([]byte(entry), []byte("\n"))
	trailingNL := len(data) > 0 && data[len(data)-1] == '\n'
	body := data
	if trailingNL {
		body = data[:len(data)-1]
	}
	if len(body) == 0 {
		return nil, false
	}
	lines := bytes.Split(body, []byte("\n"))
	low := max(len(lines)-scrubWindow-len(want), 0)
	for i := len(lines) - len(want); i >= low; i-- {
		if !linesEqual(lines[i:i+len(want)], want) {
			continue
		}
		from, to := i, i+len(want)
		if from > 0 && isTimestamp(lines[from-1]) {
			from--
		}
		rest := append(append([][]byte(nil), lines[:from]...), lines[to:]...)
		out := bytes.Join(rest, []byte("\n"))
		if len(rest) > 0 && trailingNL {
			out = append(out, '\n')
		}
		return out, true
	}
	return nil, false
}

func linesEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// isTimestamp reports whether a history file line is a bash timestamp
// (`#1700000000`).
func isTimestamp(l []byte) bool {
	if len(l) < 2 || l[0] != '#' {
		return false
	}
	for _, c := range l[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func replaceFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, perm)
	}
	if werr == nil {
		werr = os.Rename(name, path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}
