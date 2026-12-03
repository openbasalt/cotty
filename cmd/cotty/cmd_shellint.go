package main

import (
	"flag"
	"io"
	"os"
	"time"

	"github.com/openbasalt/cotty/internal/shellint"
)

func init() {
	register(command{name: "__shellint", hidden: true, summary: "helpers for cotty's shell integration hooks", run: runShellint})
}

// maxHistoryEntry bounds the entry read from stdin.
const maxHistoryEntry = 1 << 20

// runShellint serves the bash hook: `cotty __shellint scrub-history
// -since EPOCH -- HISTFILE` removes the history entry it reads on stdin
// (never from its arguments, which other processes can read) from
// HISTFILE.
func runShellint(args []string) int {
	if len(args) == 0 || args[0] != "scrub-history" {
		return fail("usage: cotty __shellint scrub-history [-since EPOCH] -- HISTFILE")
	}
	fs := flag.NewFlagSet("__shellint scrub-history", flag.ContinueOnError)
	since := fs.Int64("since", 0, "the time the command line was accepted (seconds since the epoch)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		return fail("scrub-history needs the history file")
	}
	entry, err := io.ReadAll(io.LimitReader(os.Stdin, maxHistoryEntry))
	if err != nil {
		return fail("%v", err)
	}
	var t time.Time
	if *since > 0 {
		t = time.Unix(*since, 0)
	}
	_, err = shellint.ScrubHistory(fs.Arg(0), string(entry), t)
	clear(entry)
	if err != nil {
		return fail("%v", err)
	}
	return 0
}
