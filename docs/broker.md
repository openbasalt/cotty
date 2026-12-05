# Broker and attach client

How a session behaves for the person. The wire contract is
[protocol.md](protocol.md); the vt library choice is [vt.md](vt.md).

## Commands

```
cotty                 (on a terminal; same as cotty tui)
cotty tui
cotty new [--name N] [--ai] [--require-confined] [--policy confirm] [-d] [-- shell argv]
cotty attach [session]
cotty ls
cotty share [--off] [--require-confined[=false]] SESSION
cotty kill SESSION
cotty secrets list | add NAME [SOURCE] | remove NAME | check [NAME]
```

`cotty new` starts one broker process per session (detached, its own
kernel session, stderr in `$XDG_RUNTIME_DIR/cotty/<name>.log`) and attaches
to it. The broker runs `$SHELL` as a login shell unless a command follows
`--`. `--ai` shares the session with agents from the start; otherwise
`cotty share` or the `^] s` hotkey does it. `-d` starts the session without
attaching and prints the reattach code.

`--require-confined` (off by default) refuses agent connections whose
assurance is `weak`: agents started without `cotty agent`, or any program
of yours that speaks the protocol, including one in namespaces it made
itself (`unshare -U`) or tagged by the guard at its own request. The
broker accepts a confinement only when the trusted cotty binary built it
(docs/security.md, Assurance levels); a program that already has your
rights can still start a confined MCP server for itself, so this keeps
out agents that skipped `cotty agent`, not a program that is out to
deceive you. They get `confinement_required`, the
audit log records the refusal and the status line counts it. Without the
option such agents are accepted and the status line shows them in red,
with the reason ("1 unconfined agent (not started with cotty agent)", "1
agent from an untrusted cotty binary" for an agent `cotty agent` started
from a cotty binary the broker does not trust, "1 agent without
Landlock"; docs/security.md, Assurance levels), so you always know when
an agent could reach more than cotty shows it. The broker log names each
weak agent and why, and `cotty ls` shows the session's assurance with
the reason (`weak (untrusted cotty binary)`). `cotty share --require-confined SESSION` turns it on
for a running session (and closes the weak agents already connected);
`--require-confined=false` turns it off; plain `cotty share` keeps the
setting.

`--require-confined` is also what makes an agent's binding hold: only a
confined agent carries a binding the broker can trust (`cotty agent
--session`, A session that runs an agent below), so in such a session
every agent admitted is limited to the sessions it was started for.
Without it a weak agent reaches every shared session.

## The session manager

`cotty tui`, or `cotty` alone on a terminal, lists the sessions and acts
on them. Without a terminal `cotty` prints the usage as before; inside
`cotty agent` the manager does not start.

Each session shows its name, age, size, people attached, agents
(connected, and `+Ni` for agents `cotty agent --session` started that
are not connected now), shared or hidden (`conf` when only confined
agents are accepted), policy, assurance (with the reason when weak) and
what needs you: a lit secret prompt (`LOCK sudo`, with the lock colour
and whether an agent started the program in the details), a person
asking to attach, an agent line waiting for your answer, an agent asking
for the keyboard. Sessions that need you are marked `!` and listed
first. The list follows the brokers live (they push a change; nothing
is polled while nothing changes), sessions that start or end appear and
go at once, and the selected session's details are under the list.

Every action has a plain letter, since phone keyboards send Escape and
Ctrl combinations poorly:

| Key | Action |
| --- | --- |
| `j` `k` (or Down, Up), `1` to `9` | select a session |
| `a` or Enter | attach; `^] d` in the session detaches back to the list |
| `n` | new session: a name (empty takes the next free number), then `a` shared with agents, `p` policy auto or confirm, `r` confined agents only, `d` start detached; `y` or Enter starts it |
| `e` | end the session (asks first; with a person attached, the reattach code) |
| `s` | share the session with agents, or hide it (asks for the reattach code) |
| `c` | where to find the reattach code (shown at detach, and with `^] c` in an attached client) |
| `g` | show the command that starts an agent bound to the session, `cotty agent --session NAME -- `, and copy it where the terminal lets a program set the clipboard (OSC 52) |
| `r` | look for sessions again |
| `?` | the keys |
| `q` | quit |

In a text field Backspace on an empty field leaves it, and in a question
`n` answers no, so Escape is never needed (it works too). From 100
columns each session takes one row with every column; from 60 the
columns are short (`P` people, `SH` shared, `POL` policy, `ASSUR` level)
and the details below the list say the rest; under 60 each session
takes two rows. The screen follows a resize at once.

Attach, new, end and share leave the manager's screen and run `cotty
attach`, `cotty new`, `cotty kill` and `cotty share` on the terminal,
from the manager's own binary: the reattach code is asked for the same
way (echo off), and with a person attached that person approves. On a
session with a person attached, `a` says first where the code comes
from: the attached client is asked to let this terminal in (y there
allows it and copies the code to the clipboard), and `^] c` there shows
the code. Esc, or Backspace on the empty field, cancels the code prompt
and goes straight back to the list, as the manager's own forms do with
the same keys (nothing in the manager needs Esc: every action is a
plain letter). After
an attach or a new session the manager waits for a key, so the
reattach code printed at detach (or by `new -d`) can be noted, then the
list comes back; the result of `e` and `s` shows in the list. The
manager never holds a code: the broker gives it only to the client that
detaches and to an attached client (`^] c`), and `c` says so.

Run in a session's own terminal (a person who typed `cotty` at its
prompt, or an agent), the manager is read only: the brokers do not
count a process of a session as a person, so it shows what they tell an
agent (shared sessions only, nothing that waits for you) and offers no
action but `g`. It does not make the session an agent host.

Its broker operations and the role each needs are in
docs/security.md, The session manager.

## Confirm policy

`--policy confirm` holds every Enter an agent types until you accept the
line (`^] y`) or reject it (`^] n`). What the agent types before the Enter
reaches the shell at once, so under this policy agents are refused
(`policy_denied`) every key and character that makes the line editor act
on its own:

- Tab and BTab. Completion runs programs: bash-completion runs
  `./configure --help` to list its options and `make -npq`, which
  evaluates `$(shell ...)` in a Makefile, and zsh's completion does the
  same. A file the agent wrote in the project would run with your rights
  before you were asked anything.
- Up, Down, PgUp and PgDn: they recall the shell's history, commands
  typed in private mode included (see Private mode below).
- Esc, Insert, F1 to F12 and every Ctrl and Meta key except C-c: among
  them C-p, C-r, M-. and M-< recall history, and C-x C-e, M-C-e
  (shell-expand-line) and C-o run or submit the line.
- In text: tabs, control characters other than Enter, Backspace and C-c,
  escape sequences, the history expansion characters `!` and `^`, and,
  when the shell's locale is not UTF-8, bytes above 0x7f. Space bound to
  magic-space (oh-my-zsh does that) expands `!!` or `^old^new` on the
  screen without an Enter, and after an Enter the expanded line, not the
  one you approved, would run. Every `!` is refused, also where a shell
  would not expand it (`!=`, `! cmd`): with Left, Backspace and more text
  an agent turns `echo ! ` into `echo !-2`, which the next Space expands
  (an agent writes `-ne`, `test -z` or a script file instead). In a C or
  POSIX locale readline reads bytes above 0x7f as Meta keys, and M-C-e
  runs the command substitutions of the line.

Left are text, Enter (held), Backspace, Delete, Space, Left, Right, Home,
End and C-c. These decisions follow the default bindings of bash
(readline) and zsh (zle), in emacs and vi mode. A binding of your own that
makes one of the keys left run something (a widget on Space or End) is not
known to cotty, and neither is readline's `convert-meta` turned on in a
UTF-8 locale. Under the default policy (`auto`) an agent types and runs
whatever it wants.

## A key the shell still waits for

readline and zle read some keys as the start of a longer sequence and
wait for the next key, with no timeout: Esc (a Meta prefix), C-x, C-]
(character search: the next character is the one to look for), Esc C-]
and a numeric argument (Esc and digits, which repeats the next key). A
key left like that by you is finished by the first byte an agent types:
an agent's `echo hi` after your Esc runs as M-e and `cho hi`; after Esc
3 it becomes `eeecho hi`. `Ctrl-]` `Ctrl-]` sends a literal C-] to the
shell, which is readline's character search.

The broker follows the bytes it writes while the shell's line editor
reads them (default emacs bindings of bash and zsh) and refuses agent
input with `key_pending` while a sequence someone else started is open;
the status line shows `Esc pending (^C)` (or `C-x`, `C-]`, `Esc+digits`).
Finish the key, or press C-c, and the agent may type again. An agent's
own open sequence does not stop that agent (Esc and then b in two calls
is M-b), but it stops other agents. A job that takes the terminal ends
the sequence. Not followed: vi mode (after Esc the line editor stays in
command mode, where letters are commands, until you type i or a) and
custom bindings that turn other keys into prefixes.

## The session's shell

The shell runs with `HISTFILE` set to
`$XDG_STATE_HOME/cotty/sessions/<name>/history` (default
`~/.local/state/cotty/sessions/<name>/`, mode 0700) and
`COTTY_STATE_DIR` naming that directory for shell integration scripts.
History and integration state therefore never land in a directory an agent
may write (its project), whatever the working directory is; `cotty agent`
refuses `~/.local/state/cotty` and `~/.config/cotty` (and their parents) as
a project or extra path. A shell startup file that sets `HISTFILE` itself
wins; keep it outside your projects.

The history ends with the session. When the session ends (`cotty kill`,
or its shell exits), the broker removes
`history` from that directory once the shell has exited, while it still
holds the session name's lock, so a new session with the same name
starts with an empty history. Kept, a new session of an old name would
offer the earlier session's commands to Up, `!!` and `history`, for you
and for every agent of the new session, including lines typed under an
older cotty that did not keep private mode lines out of the history.
A history you want across sessions belongs in a `HISTFILE` your startup
file sets.

## Shell integration

When the session's shell is bash or zsh, started as the session's default
shell (`$SHELL`, no command after `--`) or as a lone `bash` or `zsh`
(`cotty new -- zsh`), the broker loads cotty's shell integration into it
(internal/shellint). Your startup files still run as the shell would run
them:

- bash starts in POSIX mode with `ENV` naming
  `~/.local/state/cotty/sessions/<name>/shell/bash.sh`, the only file bash
  reads in that mode. The script turns POSIX mode off, gives back `ENV` and
  `POSIXLY_CORRECT` as they were, reads `/etc/profile` and the first of
  `~/.bash_profile`, `~/.bash_login`, `~/.profile` for a login shell
  (`shopt login_shell` stays true), or `/etc/bash.bashrc` and `~/.bashrc`
  otherwise, then installs the hooks.
- zsh starts with `ZDOTDIR` naming the `zsh` directory next to it, whose
  `.zshenv` gives `ZDOTDIR` back (or unsets it), reads your `.zshenv`, and
  loads the hooks in an interactive shell; zsh then reads your
  `.zprofile`, `.zshrc` and `.zlogin` from your own `ZDOTDIR`.

The hooks print OSC 133 marks: prompt start (`A`, with `cotty=1`), command
start at the end of the prompt (`B`, put back at every prompt when a prompt
framework rewrote it), command executed (`C`) and command finished with
its exit code (`D`). In bash the hook runs first in `PROMPT_COMMAND`
(`$?` is kept for yours) and `C` comes from `PS0`; in zsh they are
`precmd`, `preexec` and `zshaddhistory` functions. They also keep command
lines typed in private mode out of the history (Private mode below, and
docs/security.md, Private mode and shell history), and in zsh a
`TRAPWINCH` (unless you have one) redraws the prompt when the broker asks
(after private mode). fish is not covered: run it as a command and it
gets no integration.

`COTTY_SHELL_INTEGRATION=0` in the environment of `cotty new` turns the
integration off for that session; the shell then starts exactly as
before. Any other command after `--` (`bash --norc`, a script) is left
alone.

The broker sets `RLIMIT_CORE` to 0, soft and hard, before it starts the
shell, so no session child can write a core file (a crashing program that
held a password) or raise the limit again.

## Status line and hotkeys

The attach client keeps the terminal's last row for a status line drawn by
cotty. The session's terminal is one row shorter; the client rewrites
scroll margins and absolute row moves so no program can write into that
row, and redraws it after every burst of output. It shows the session name,
the lock, private mode, a pending agent line, pending attach requests, who
holds the keyboard, an agent's request for the keyboard (also while you
hold it, which is when it matters), a key of yours the shell still waits
for (A key the shell still waits for, above), unconfined agents (red) and
agents refused by `--require-confined`, `runs an agent: hidden from
agents` while an agent runs on the session's terminal, what the agent
just typed (with several agents attached, which agent: `agent claude
4242> make test`, the command `cotty agent` started and the pid of its
init stage; for an unconfined agent the name of the process that started
its MCP server, which that process chose), the number of agents that may
type (`agents:2 (1 idle)`, below), `confined-only` when the session
requires confined agents, and the assurance level. In private mode it reads `PRIVATE` while the session's
shell with cotty's integration is in front, and `PRIVATE: screen hidden,
history not covered` otherwise (no integration, a nested shell, ssh, a
REPL, an agent CLI or any other program in front). While the foreground
job runs as root (a member with effective uid 0: `sudo`, `su`, a root
shell; issue #21) the whole line turns red and reads `# ROOT: NAME`, so
a monochrome terminal says it too; agents get the fact in their state
(`foreground program: sudo (pid N), runs as root`). A pending attach request comes first (the oldest one,
which is the one `a` and `x` answer, with a count of the others), and
names from the session are cut to a few cells, so neither can push the
lock out of the line.

The line is never wider than the terminal, so it never wraps. When it
does not fit, the client gives it up in order of importance: first what
the agent just typed and `runs an agent` (shortened, then left out); then
the keyboard notes, refused agents, a pending key and the hotkey help
take short forms, and the agents and assurance segment on the right
shortens to the assurance alone and then goes; then the alerts (attach
request, lock, private mode, a pending agent line, weak agents, a note
you asked for such as the reattach code) take short forms that keep
their main facts (a lock on a program that is not a system one, or that
the agent started; a pending agent line has no short form, the line you
approve is never left out); then the remaining notes go, what the agent
typed first and the agent's keyboard request and the hotkey help last;
last the session name and the alerts are cut, sharing the width, the
session name served first.

The agents count is who may type into the session, not only who is
connected right now. An agent CLI starts its MCP server (`cotty mcp`)
lazily and may stop it when idle, so a connection count reads 0 until
the agent's first tool call and drops while the agent still runs. The
broker also counts every `cotty agent` run that is bound to the session
(`--session NAME`, or `--all-sessions`) and alive, and shows those
without a connection as idle: `agents:2 (1 idle)` is one agent connected
and one bound agent whose MCP server is not connected. `cotty ls` shows
the same in its AGENTS column (`2 (1 idle)`) when run from a terminal;
without one it is not classified as a person and, like an agent, is
not told about agents that are not connected. An agent started with
`--all-sessions` counts in every shared session it may reach, the same
way. The broker learns of a bound agent from the kernel, not from the
agent (docs/security.md, Agent scope): pid 1 of a pid namespace of its
own running the broker's own trusted binary as `cotty agent`'s init
stage, whose parent is the launcher; the binding is read from that init
stage's arguments. It looks every second and when the foreground job
changes, and watches each bound init stage with a pidfd: when the
launcher ends, its init stage is killed and the agent leaves the count
at once. Weak agents (started without `cotty agent`, by a cotty binary
the broker does not trust, or without Landlock) have no binding the
broker can trust and count only while connected; `--require-confined`
keeps them out. A session that is not shared shows `not shared`, and
one whose terminal runs an agent counts no idle agent, since no agent
may reach it then.

After the terminal changes size the client repaints the whole screen
from its own copy of the session, then draws the status line in the new
last row. It does not try to erase the old status line: many terminals
(VTE, which GNOME Terminal and Ptyxis use, kitty, foot, Konsole, iTerm2)
rewrap every row on a width change, the status row included, which may
then take two rows anywhere on the screen before the client learns the
new size, and some pull rows back from their scrollback when the window
grows. As with tmux and screen, rows the terminal rewrapped come back as
the session has them, cut at the new width the program now sees too;
when the terminal gets shorter the rows above the cursor go, the cursor's
row stays. While it draws, the client turns autowrap off (and restores
the program's setting after), so a line drawn for a size the terminal
has just left is cut at the last column instead of wrapping. The session
is resized to each new size in order, so several quick changes end at
the last one.

The client also drops what the session's output could use to paint,
copy into, recolour or freeze that row, or to make the person's terminal
answer as if the person had typed: rectangle and screen-fill operations,
window operations, left/right margins, palette changes, encoding and
keyboard-lock modes, OSC 52 (clipboard), DCS, APC, PM and SOS strings,
and every terminal query (device attributes, cursor and status reports,
mode, setting and capability requests, colour queries). The broker's own
terminal emulator answers the queries for the session. Only a short list
of OSC commands passes (titles, working directory, hyperlinks,
notifications, shell marks, default colours). Before each draw the
client resets charset, insert and origin mode and the pen, and puts them
back after. If the output keeps the terminal inside a sequence or a
synchronized frame for more than 100 ms, the client cancels it (CAN) and
draws the line anyway. Bracketed paste stays on in the person's terminal,
and `Ctrl-]` inside pasted text is passed on, not taken as the prefix.

Hotkeys: `Ctrl-]` then

| key | action |
|-----|--------|
| k   | take the keyboard (agents are refused) or give it back |
| p   | private mode on or off |
| y n | accept or reject the agent line waiting for confirmation |
| a x | allow or deny a pending person attach (the request also opens a prompt of its own, below) |
| s   | share the session with agents, or hide it |
| c   | show the reattach code until a key is pressed (y or Enter copies it) |
| d   | detach (prints the reattach code) |
| ?   | help |
| Ctrl-] | send a literal Ctrl-] |

`cotty new --help` and `cotty attach --help` print the same list.

### The code box and the attach prompt

`^] c` shows the reattach code in a box over the middle of the screen,
in the attached client only, until a key is pressed (60 seconds at most,
with a countdown). The box is text in the terminal, so it can be read
and selected with the mouse; it is drawn again after any output and
after a resize, and when it goes the client repaints the screen from its
own copy of the session. `y` or Enter copies the code to the clipboard:
the client writes OSC 52 to your own terminal (never into the session),
and says whether your terminal is known to take it (kitty, foot,
WezTerm, Ghostty, Alacritty, iTerm2 and Windows Terminal do; VTE
terminals such as GNOME Terminal do not; inside tmux it needs `set -g
set-clipboard on`). Any other key closes the box; no key typed while it
is shown reaches the session. The code has ten characters from an
alphabet without look-alikes (Crockford base 32: no I, L, O or U), in
two groups of five; case, dashes and spaces do not matter when it is
typed, and O, I and L are read as 0, 1 and 1.

When another terminal attaches to a session you are attached to, your
client opens a prompt of its own at once: which terminal (`pts/N`), the
pid, and the first two programs above it. `y` allows it, `n`, Esc or
Enter refuse it, and no answer within 60 seconds refuses it too; keys
are ignored for the first 0.7 seconds, so typing in the session at that
moment answers nothing, and a sequence or a paste is never an answer.
The new terminal says which terminal it is (`it names this terminal,
pts/7`): allow only a request that names the terminal you just used.
What happens next:

- Without cotty-guard (the usual case), the new terminal still needs the
  code, because nothing else proves to it that it reached your session's
  broker (Who is the person, below). `y` copies the code to the
  clipboard and leaves it on screen; the new terminal is told it was
  allowed and you paste the code there. A request you allowed is not
  asked about again once the code is entered.
- With cotty-guard loaded, the guard vouches for the broker to the new
  terminal, and `y` lets it in without any code (`cotty attach --code`
  skips this and asks for the code).
- Typing the code first works as before: the prompt then says the
  terminal already entered it, and `y` lets it in.

`n` closes the new terminal's attach (it says it was refused) and keeps
that terminal from asking again for 30 seconds. At the new terminal, Esc
or Backspace on the empty field cancels (`cotty attach` exits with status
3). Without a client that shows the prompt attached (an older cotty), the
request appears only once the code is entered, as before, and `^] a` or
`^] x` answer it.

## Private mode

`^] p` turns private mode on: agent input is refused with
`private_mode`, and what agents read is frozen at the moment it started;
rows written meanwhile read `[private]` afterwards.

In the session's own bash or zsh with cotty's shell integration, command
lines typed in private mode (also a line typed in private mode and entered
after it ended, or started before it and entered during it) stay out of
the shell's history list and out of HISTFILE, so Up, `!!`, `history`,
`fc -l` and the history file do not bring them back. The line run right
after a command during which private mode was switched is dropped too,
since the keys typed meanwhile may belong to it. How the shell learns
about private mode, and the limits, are in docs/security.md, Private mode
and shell history.

Everywhere else (a nested shell, ssh, a REPL with its own history, fish,
the integration turned off) the status line reads `PRIVATE: screen
hidden, history not covered`: there private mode hides rows, not what the
program keeps, and once it is off an agent can draw the line again (Up,
`!!`, `history`, an autosuggestion). Under `--policy confirm` the history
keys and history expansion are refused to agents (Confirm policy above),
which covers bash and zsh with their default bindings, but a `history`
you approve still prints the line. For a secret typed with echo on there:
start the command with a space and set `HISTCONTROL=ignorespace` (bash) or
`setopt HIST_IGNORE_SPACE` (zsh, which still keeps the line until the next
command runs: run any command right after it), or put the value on the
masking list (`cotty secrets add`). Your own terminal's scrollback is
outside cotty in every case.

The prompt drawn during private mode reads `[private]` too, and so would
the command typed after it on that row. When private mode ends at an empty
prompt of the integrated shell, the broker has the shell draw its prompt
again (docs/security.md, Private mode and shell history), and the next
command line reads normally.

## The lock

A secret prompt is ECHO off with ICANON on in the PTY's termios (sudo, su,
passwd, ssh, getpass, `read -s`), or ECHO off in raw mode while the
foreground process group holds a setuid-root process that has not
started a child yet (sudo-rs, Ubuntu 26.04's sudo, and sudo with
`pwfeedback` read the password that way), or a program on the secret
program list (`pinentry-curses`, `pinentry-tty`, `pinentry`, plus
`~/.config/cotty/secret-programs`). Once sudo has started the command it
was given it relays the terminal in raw mode for it, but then it has a
child and the command reads the keys: `sudo vim`, `sudo -i`, `sudo -s`,
`sudo less` do not light the lock. Setuid root comes from the kernel (a
user cannot make a root-owned setuid binary); its name is the one it was
started under, since its executable cannot be read. With the guard,
a program outside the session that opened the pts through the guard's
pts exception list (docs/guard.md) lights the lock while it runs and echo
is off, named with its parent: `LOCK pinentry-curses (exception, for
gpg-agent)`; a parent that is an agent's job marks it `(started by
agent)`. Without the guard, see A reader outside the session below. The
broker polls termios on every output chunk, before every batch of person
input and every 100 ms; after a change it holds person input for 50 ms and
reads again. The members of the foreground group are described again
when the group changes and while it is young. While the terminal is
raw with echo off and no prompt is lit (a script or a Makefile can start
sudo-rs long after it took the terminal; readline and zle keep that mode
at every idle prompt too), the members are re-checked every 50 ms from a
few `/proc` files each (alive, same executable and name, no new child in
the group), and the whole of `/proc` is walked only when that check sees
a change or 5 s have passed, outside the broker's lock. While a prompt
is lit, members that have exited are dropped, so a short helper
(`newuidmap`, `fusermount3`) does not keep the lock on after it ends. After an Enter at the shell prompt (yours, the agent's, or an
agent line you accepted), what you type next is held for up to 150 ms (or
until a secret prompt is detected), so a password typed ahead of `sudo` is
not echoed before sudo turns echo off. A program slower than that to turn
echo off still gets typeahead echoed.

The lock judges every process of the PTY's foreground process group (the
one reading the password may be any member of a pipeline, not only its
leader):

- green: every member is a process running setuid root for the user (sudo,
  su, passwd), or a root-owned binary in a system directory that the user
  cannot write and that is not an interpreter (ssh, openssl);
- amber: anything else, including shells (`read -s`), interpreters
  (python's getpass) and any pipeline with such a member, with "(started
  by agent)" when the job started after an agent line (any job that takes
  the terminal before the shell is back at its line editor, draws a prompt
  or you press Enter at the prompt).

With several members the lock names them all (`LOCK sleep | python3`).
Each process is named after the executable the lock judged, not the name
it was started under: a symlink called `sudo` to `head` reads `LOCK head
(as sudo)`. A setuid-root process (sudo, su, passwd) cannot be read by
the user, so it is named as it was started; it is a root program reading
the terminal either way.

Type a password only when the lock is lit, and read the program it names:
a green lock says the reader is a system program, not that it is the one
you expect (`head` is a system program too).

Known false negatives (the lock stays off): a program that is not setuid
root and reads a password in raw mode drawing its own field; and any
prompt inside a program that relays the terminal in raw mode for its
whole run: `sudo -i`, `sudo -s`, `ssh host`, `tmux`, `screen`, `script`,
`docker exec -it`. There the outer termios stays raw with echo off and
the foreground group is the relay, so a `sudo`, `passwd`, `read -s` or a
remote password prompt inside it does not light the lock: the agent may
type into it, and `person_typing` moves per key (nothing is echoed, so
the characters themselves do not reach the model). Use private mode
inside relays. A secret typed with echo on (`export TOKEN=...`) is
visible to the agent unless private mode is on or the value is on the
masking list.

While the lock is lit, person bytes go to the PTY only (the buffer is
wiped after the write), agent input is refused with `secret_input_active`,
and agents see `secret_input: active` until the Enter or the termios
change. Agents get one state change when the prompt starts and one when
it ends: no event, output counter or `person_typing` change per keystroke.
While the lock is lit the agent's screen is frozen as in private mode, and
rows written meanwhile (the asterisks sudo-rs and `pwfeedback` print per
key) read `[private]` afterwards, so they tell neither the length nor the
timing. Consecutive prompts with echo kept off ("Verifying - Password:",
"Sorry, try again") are reported again when the program prints.

The broker never logs person keystrokes, in secret mode or not.

### A reader outside the session

Without the guard, nothing stops a process of yours outside the session
from opening the session pts and reading what you type (a
`pinentry-curses` that gpg-agent starts with `GPG_TTY`). The broker
looks for one when the guard cannot answer (not loaded, its daemon down,
or a daemon too old for `pts-exception`): while a job (not the shell at
its line editor) has the terminal with echo off and no prompt rule
explains it, it scans `/proc/*/fd` of your processes for the session pts
and lights the lock for the first holder that is neither the broker nor
in the session (the shell's session, or a descendant of the broker):
`LOCK pinentry-curses (not a system program) (outside the session, for
gpg-agent)`. It is never green, and agent input is held and the agent's
view frozen as for any secret prompt. The lock ends when that process
exits or the job leaves the terminal.

The scan runs with the same timing as the guard question (before person
input, at most every 10 ms, and after output, at most every 250 ms) and
never under the broker's lock. Each pass reads the `/proc` directory and
looks only at the descriptors of processes it has not seen before or
that started less than 2 s ago; the descriptors of every process are
read again at most every 5 s, and never on the path of a key. A process
that kept the session terminal after it left the session (a daemon
started from the shell that did not close its standard input) lights the
lock while a job reads with echo off; close its descriptors
(`</dev/null`). Not seen: a reader while the shell sits at its prompt
(readline and zle keep echo off there, so every such daemon would lock
the session), and a holder another user owns (it cannot open your pts).

## Who is the person

The broker classifies each connection from the kernel's view of the peer
(protocol.md section 6). On top of that, a person connection is admitted
when:

1. it proves the creator token (the attach that `cotty new` runs itself);
2. or it proves the reattach code; when a person is already attached,
   that person then approves it as well, in the prompt above or with `^]
   a` (the request shows the pid, program, terminal and the names of its
   first two parents, which a program can choose; one request at a time; a
   request whose client went away is dropped at once, and a terminal whose
   request was denied waits 30 seconds before it may ask again). That
   person is asked as soon as the terminal connects, before the code
   (and can hand it the code with `y`), when the attached client shows
   the prompt and the requester does not run under an agent connected to
   the session;
3. or, with cotty-guard loaded and keeping the session's socket, the
   attached person's approval alone admits it: the guard is what tells
   the new terminal that it reached the session's broker.

Without the guard an approval alone is not enough: the code is what lets
the client check that it reached the session's broker, which proves it
back.

The reattach code is printed at detach and shown with `^] c`. It is read
from the terminal with echo off, never from arguments or the environment,
and never sent: the client and the broker prove it to each other
(protocol.md section 7), so a process that took the socket's place does
not learn it. It rotates when a person attaches with it, also when the
attached person denies that attach or does not answer (`cotty share` and
`cotty kill` leave it valid, and cannot read the next one); three wrong
codes from one terminal lock admission from that terminal for 30
seconds. The real code prompt is the attach client's, in a terminal of
its own: it never appears inside a session's screen. A program in the
session can draw a fake `Reattach code:` prompt there; do not type a
code into a session.

Before sending anything the attach client checks that the process on the
socket is the session's broker: a private runtime directory, the pid and
start time the session metadata names (or the pid `cotty new` started),
not dumpable, running `cotty __broker`. A process of yours can forge
those; with cotty-guard loaded the guard confirms, as root, that the
listener is the registered broker of that session name and runs the
installed binary. And whatever the listener is, the client refuses an
admission the broker does not prove (the creator token or the code).
With several sessions `cotty attach`, `share` and `kill` need the session
name.

If the terminal closed without a detach and nobody noted the code, the
session cannot be reattached, but it can be ended: while no person is
attached, `cotty kill NAME` from a terminal of your own ends it without
the code (issue #19), and the name is free again. `cotty new --name NAME`
for a name in use says so. With a person attached, `cotty kill` asks for
the code (end the session from the attached client, or show the code
there with `^] c`). The broker allows the kill without the code to a
process it classifies as a person (the rules above: the trusted cotty
binary at a terminal outside every cotty session, not in an agent's
namespaces or cgroup, not tagged by the guard), and that connection may
do nothing else. Such a process could already end the session with a
signal to the broker; agents under `cotty agent` cannot see the session
socket at all (docs/security.md, Ending a detached session). Reattaching
stays behind the code at every level: the person's role reads the
unmasked screen and types as you.

A session started by one cotty binary is attached, shared and ended with
that binary: the broker admits a person only from its own executable.
When the client is another copy (an installed `cotty` and a build named
`cotty-test`), it says which binary started the session ("run the same
command with /usr/local/bin/cotty").

One broker per session name: a broker holds a lock on
`$XDG_RUNTIME_DIR/cotty/NAME.lock` while it runs, refuses a name whose
lock is held (before it starts the shell, so your login files never run
for a refused broker), and never removes a socket that still answers. With the
guard loaded the name is also registered with it, and the socket is
claimed: no other process, another broker included, can remove or
replace it while the broker runs.

## A session that runs an agent

A session whose terminal runs an agent is out of every agent's reach,
its own agent included. Typing into that terminal lands in the agent
CLI's input box: one agent could give another instructions as if it were
you, or answer its permission prompts, and reading it shows the agent's
whole conversation.

The broker owns the PTY and sees its processes: the shell, its
descendants, and everything in the shell's kernel session or with the
session pts as its controlling terminal. The session runs an agent while
one of them is `cotty agent` (the launcher, its init or exec stage), a
`cotty mcp`, a process in a `cotty-agent*` cgroup, or a process that
connected to the session as an agent. The launcher is your process and
stays where you started it; a confined agent cannot see, signal or trace
it, and when it ends every process of the agent is killed. The broker
checks every second, at every poll while a new foreground job is younger
than 500 ms, at every agent hello and before an agent op when the last
check is older than 250 ms. A `cotty agent` started in a session does not
wait for that: before it starts the agent it sends one agent hello to the
session it runs in (`COTTY_SESSION`), which hides the session at once.

While it runs, the broker removes the session's agent endpoint (agents
do not see its name in their directory), closes every agent connection,
refuses new ones with `agent_host`, and hides what the terminal shows
from agents as private mode does: once the agent exits the session is
reachable again, and the rows written meanwhile read `[private]`. The
audit log records `agent.host` with what was found.

It is not private mode. The private state the shell integration reads
does not change (Shell integration above), so the commands you type
around the agent stay in the shell's history as usual, and the status
line shows `runs an agent: hidden from agents`, not `PRIVATE`. The
prompt the shell drew when the agent exited is one of the hidden rows;
when the shell waits there with an empty line, the integrated shell is
asked to draw it again, as when private mode ends, so the command you
type next on that row is readable to agents.

A process of the session that only asks about it (the `info` role:
`cotty ls`, `cotty doctor` or the session manager typed at its prompt)
is not an agent: its connection is refused with `agent_host`, and the
session stays reachable for the agents it is shared with (issue #23).
`cotty ls` run inside a session therefore lists that session without
details.

An agent CLI you start without `cotty agent` is seen only through its
`cotty mcp` or its own connection to the session it runs in; it can
leave the session's process tree first (`setsid`, `systemd-run --user`),
and it has your rights anyway (docs/security.md, Agent scope).

Each confined agent reaches only the sessions `cotty agent --session`
named (or every one with `--all-sessions`; docs/confinement.md, The agent
endpoint); other sessions answer `not_bound`, to `info` too, so
`term_sessions` does not list them.

## Limits

At most 128 connections at a time on the session socket and 128 on the
agent endpoint (separate counts, so agents cannot fill the person's), 8
concurrent waits per connection. Every write to the PTY (person keys,
agent text, terminal query answers) has a 2 second deadline: an agent
that types more than the PTY buffers into a program that does not read
gets `internal` ("the program did not read its input in time") instead
of blocking the broker, and your keys reach the PTY again as soon as it
has room.

## Masking list

`cotty secrets` keeps references, never values, in
`~/.config/cotty/secrets.conf` (internal/secretsrc):

```
cotty secrets add GITHUB_TOKEN                     # typed with echo off, kept in secrets.env (0600)
cotty secrets add HUB_KEY --command 'ai-hub secret get openai/api-key'
cotty secrets add NPM_TOKEN --pass dev/npm
cotty secrets add DB_PASSWORD --secret-service service=db,user=app
cotty secrets list                                 # names and references
cotty secrets check                                # reads each value, prints ok or the error
cotty secrets remove GITHUB_TOKEN
```

Each broker reads every listed value when the session starts (a keyring
may ask to be unlocked; `cotty new` waits for it) and masks it, and the
built-in token rules, in everything agents read (protocol.md section 9).
A secret added later is masked in a running session when the agent calls
`term_mask NAME`. Secret Service references need `secret-tool`; `cotty
doctor` says whether it is installed.

Where the values live: the masking engine copies each value into memory
locked with mlock outside the Go heap and zeroes it when the session ends;
the copies read from the sources are zeroed right after. The terminal
model is different: its grid and scrollback hold what the session printed,
secrets included, unmasked, in ordinary memory. Both are protected the
same way: the broker is not dumpable (no ptrace, no /proc/PID/mem, no core
file for processes of the same user) and a confined agent cannot see the
broker at all (docs/security.md).

## Audit

`$XDG_STATE_HOME/cotty/audit.jsonl` (default `~/.local/state/cotty/`),
hash-chained JSON lines in basalt-agent's format: session start and end,
attaches with role, admission and assurance, agent input (masked) and
lines, confirmations, secret prompt start and end (program only, a
keystroke count only with `--count-secret-keys`), masking hits by name,
private mode, keyboard hold, sharing, agents refused by
`--require-confined`, an agent found running on the session's terminal
and gone again (`agent.host`).

`mask.probe`: a masked value tells whoever prints text that it is on the
list, so an agent could guess a weak secret by printing candidates and
reading which ones come back masked. Hits for the same name at five or
more different lines within a minute are recorded as `mask.probe`
(outcome `suspected`, with the name and count, never the text). A value
that simply stays on screen hits one line, however often it is read.

## Tests

Unit tests run anywhere (`go test ./internal/...`). Everything that starts
sessions runs in a VM (`tests/lab/vm-broker.sh test`, Fedora 44 cloud
image, or Ubuntu 26.04 with `DISTRO=ubuntu2604`, qemu as the user): a scripted person types through a PTY into
`cotty new` and `cotty attach`, a test agent reads the socket, and the
tests check detection of sudo, `read -s`, python getpass, `openssl passwd`
(two prompts), su, passwd, ssh and zsh `read -s`; no detection for bash
readline, zsh line editing (emacs and vi modes), vim, less and htop;
sudo with pwfeedback (detected, asterisks hidden from the agent), a wrong
sudo password and its retry, and no secret input while sudo runs `vim`,
`-i`, `-s` or `less`; that no typed secret reaches what the agent
received, the audit log or the broker logs (with a control test showing
the check finds visible text); raw passthrough; arbitration, private mode,
the confirm policy and person admission.
