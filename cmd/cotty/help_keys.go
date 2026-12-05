package main

import (
	"flag"
	"fmt"
	"os"
)

// sessionKeysHelp is the keys section of the help of the commands that
// open or attach a session (internal/attach, hotkey). Kept in step with
// the hotkeys there and docs/broker.md.
const sessionKeysHelp = `Keys in the session: press Ctrl-] then
  k        take the keyboard (agents are refused) or give it back
  p        private mode on or off
  y  n     accept or reject the agent line waiting for confirmation (--policy confirm)
  a  x     allow or deny a pending person attach request (the request
           also opens a prompt of its own: y allows, n refuses)
  s        share the session with agents, or hide it
  c        show the reattach code until a key is pressed (y or Enter
           copies it to the clipboard with OSC 52)
  d        detach (prints the reattach code)
  ?        this list, in the status line
  Ctrl-]   send a literal Ctrl-]
`

// sessionUsage returns a flag usage function that prints the usage line,
// the flags and the session keys.
func sessionUsage(fs *flag.FlagSet, line string) func() {
	return func() {
		fmt.Fprintln(os.Stderr, "usage: "+line)
		fs.PrintDefaults()
		fmt.Fprintln(os.Stderr)
		fmt.Fprint(os.Stderr, sessionKeysHelp)
	}
}
