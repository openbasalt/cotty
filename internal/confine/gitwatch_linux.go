package confine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// watchedGitNames are files that redirect git when they appear in a git
// directory that lacks them: commondir points git at another directory
// for config and hooks.
var watchedGitNames = []string{"commondir"}

// watchTarget is a directory and the names that must not appear in it.
// With Quarantine an entry that appears is moved aside (renamed in the
// same directory) instead of removed: the person, who shares the
// session and runs unconfined, may have created it.
type watchTarget struct {
	Dir        string
	Names      []string
	Quarantine bool
}

// gitWatchTargets returns what the launcher watches: the git directories
// without commondir, and the top of a project without .git (a .git there
// would be used by the person's git, with hooks and config the agent
// chose).
func gitWatchTargets(gitDirs []string, initDir string) []watchTarget {
	var out []watchTarget
	for _, d := range gitDirs {
		out = append(out, watchTarget{Dir: d, Names: watchedGitNames})
	}
	if initDir != "" {
		out = append(out, watchTarget{Dir: initDir, Names: []string{".git"}, Quarantine: true})
	}
	return out
}

// quarantineSuffix marks a .git moved aside by the launcher.
const quarantineSuffix = ".cotty-quarantine-"

// disarm takes p out of git's way: removed, or renamed to
// p.cotty-quarantine-RANDOM with quarantine (removed when the rename
// fails). It returns where p went ("" when removed or gone).
func disarm(p string, quarantine bool) string {
	if _, err := os.Lstat(p); err != nil {
		return ""
	}
	if quarantine {
		for i := 0; i < 5; i++ {
			q := p + quarantineSuffix + randomHex(4)
			// RENAME_NOREPLACE: never over an entry the agent placed at
			// the quarantine name.
			if err := unix.Renameat2(unix.AT_FDCWD, p, unix.AT_FDCWD, q, unix.RENAME_NOREPLACE); err == nil {
				return q
			} else if errors.Is(err, unix.ENOENT) {
				return ""
			}
		}
	}
	_ = os.RemoveAll(p)
	return ""
}

// watchGitDirs watches targets (outside the confinement, with inotify)
// for one of their names appearing. On a hit it disarms the entry (a
// file, a link or a whole directory), then calls hit with its path and
// where it was moved ("" when removed). The returned function stops the
// watch.
func watchGitDirs(targets []watchTarget, hit func(path, moved string)) (func(), error) {
	if len(targets) == 0 {
		return func() {}, nil
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	type watched struct {
		dir        string
		names      map[string]bool
		quarantine bool
	}
	wds := map[int32]watched{}
	for _, t := range targets {
		wd, err := unix.InotifyAddWatch(fd, t.Dir, unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_ONLYDIR)
		if err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("watch %s: %w", t.Dir, err)
		}
		w := wds[int32(wd)]
		if w.names == nil {
			w = watched{dir: t.Dir, names: map[string]bool{}, quarantine: t.Quarantine}
		}
		for _, n := range t.Names {
			w.names[n] = true
			// An entry created before the watch started.
			p := filepath.Join(t.Dir, n)
			if _, err := os.Lstat(p); err == nil {
				moved := disarm(p, t.Quarantine)
				go hit(p, moved)
			}
		}
		wds[int32(wd)] = w
	}
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			select {
			case <-stop:
				return
			default:
			}
			for off := 0; off+unix.SizeofInotifyEvent <= n; {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
				name := ""
				if ev.Len > 0 {
					raw := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(ev.Len)]
					name = strings.TrimRight(string(raw), "\x00")
				}
				off += unix.SizeofInotifyEvent + int(ev.Len)
				if w, ok := wds[ev.Wd]; ok && w.names[name] {
					p := filepath.Join(w.dir, name)
					hit(p, disarm(p, w.quarantine))
				}
			}
		}
	}()
	// The descriptor stays open until the process exits: closing it under
	// the blocked read could hand its number to another file.
	return func() { close(stop) }, nil
}
