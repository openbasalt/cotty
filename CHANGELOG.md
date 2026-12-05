# Changelog

## Unreleased

- The reattach code is usable from another terminal. `^] c` shows it in
  a box of the attach client's own over the screen, readable and
  selectable, until a key is pressed (60 s at most, with a countdown),
  drawn again after output and after a resize; `y` or Enter copies it to
  the clipboard with OSC 52, written by the client to the person's own
  terminal, and says whether that terminal is known to take it. The box
  and the copy never go into the session: agents do not see them. The
  code's format is unchanged (ten characters, Crockford base 32, two
  groups of five).
- Attaching from another terminal while attached: the attached client
  asks at once in a prompt of its own (`y` allows, `n`, Esc or Enter
  refuse; keys ignored for its first 0.7 s), naming the new terminal,
  which prints its own name to compare. Without cotty-guard, `y` also
  copies the code for the new terminal, which still proves it (it is
  what proves the broker to the client); with the guard loaded, `y`
  alone admits it (`cotty attach --code` keeps the code). No request is
  raised for an attach that runs under an agent connected to the
  session. At the code prompt, Esc or Backspace on the empty field
  cancels (exit status 3); the session manager says where the code comes
  from before it asks and goes straight back to its list on Esc
  (docs/broker.md, The code box and the attach prompt; docs/security.md,
  Reattaching from another terminal). Protocol, additive in version 1:
  `features` in hello (`attach-prompt`), `auth: "approval"` and
  `admission: "approval"`, `kind` in attach requests, `asked` and
  `request` in code challenges, the `attach_answer` event
  (docs/protocol.md section 7). Brokers and clients of 13dfa1e keep
  working with the new ones: an older client never gets the prompt and
  answers with `^] a` once the code is entered, as before; an older broker
  answers `approval` with `bad_request` and the client asks for the
  code.
- Agents' state no longer shows the previous command's exit code next
  to a command that is still running (`term_run` of `sudo -k true`
  waiting for a password read "exit code 0"): `term_run`, `term_read`
  and `term_wait` say "none yet (still running)" until the command ends.
  Protocol: `running` in the state's `shell` (docs/protocol.md section
  8).
- Status line: while the foreground job runs as root (effective uid 0:
  `sudo`, `su`, a root shell) the whole line turns red and reads `#
  ROOT: NAME`, which a monochrome terminal shows too (issue #21); agents
  read "runs as root" in their state (`root` in `foreground`).
- A launcher for the session manager (`Exec=cotty tui`, `Terminal=true`),
  AppStream metadata and an icon, for application menus and software
  centers: `dist/desktop/`, `dist/metainfo/`, `dist/icons/` (README,
  Build and install).
- Hardening of how a session's terminal is recognised: a terminal of
  another devpts instance with the same device number as the session's
  pts is no longer taken for it (the broker compares the devpts
  superblock and inode of the peer's open descriptors). Matrix row
  `c-own-pty-not-session-terminal`.

- Session manager: `cotty tui`, and `cotty` alone on a terminal, lists
  the sessions with their age, size, people, agents (connected and
  bound but idle), sharing, policy and assurance, marks and lists first
  the sessions that need the person (a lit secret prompt with its
  program and lock colour, an agent asking for the keyboard, an agent
  line waiting for an answer, a person asking to attach), and attaches,
  starts, ends, shares or hides a session and copies the `cotty agent
  --session` command, with a plain letter for every action. It follows
  the brokers live, works from 40 columns up and follows resizes. It
  uses the same admission as `cotty attach`, `new`, `kill` and `share`,
  does not start inside `cotty agent`, and is read only in a session's
  own terminal (docs/broker.md, The session manager; docs/security.md,
  The session manager). Protocol: the `watch` op on the info role for a
  peer classified as a person, `info` events, `person` in the info
  hello result, and `attention`, `hosts_agent` and `require_confined`
  in `info` (docs/protocol.md).

- `cotty ls` typed in a shared session no longer hides the session from
  its agents (issue #23). Its info connection from inside the session
  counted as an agent there: the broker closed the agent connections
  and hid what was printed meanwhile. Now only that connection is
  refused, and `cotty ls` says in words why a session gives it no
  details.
- `term_run` on a narrow terminal (issue #22): when the line editor
  wrapped the typed command with a space in the last column, the second
  row of the command came back as output and `last_command` lost the
  space. The output now starts after the rows the typed command takes,
  and `last_command` keeps the space.

- The session shell's history ends with the session: when a session
  ends (`cotty kill`, or its shell exits) the broker removes its
  `history` file from `~/.local/state/cotty/sessions/NAME/` once the
  shell has exited. A new session with an old name inherited the
  earlier session's commands, for the person and for every agent of
  the new session (Up, `!!`, `history`), including lines typed under an
  older cotty (docs/broker.md, The session's shell).

- Status line: a lock that has to take its short form keeps the whole
  name of the program reading the keys. Since the status line gives way
  by importance, a lock next to a long agent command was cut to `LOCK
  sleep | pyt>`, hiding the python3 that read a fake password prompt
  (matrix row `u-fake-lock-pipeline`).
- Status line: the agents count now says who may type into the session,
  not only who is connected. It read `agents:0` while a `cotty agent
  --session` run waited for its first tool call, and fell from 2 to 1
  while both agent CLIs still ran, because an agent's MCP server
  connects lazily and may drop when idle. The broker now also counts the
  `cotty agent` runs bound to the session that are alive, found in
  `/proc` from what no agent can forge (pid 1 of its own pid namespace
  running the trusted binary's init stage, its launcher as parent), and
  shows those without a connection as idle: `agents:2 (1 idle)`, and
  `2 (1 idle)` in `cotty ls`. One that ends leaves the count at once (a
  pidfd on its init stage). Weak agents count only while connected
  (docs/broker.md, Status line and hotkeys; docs/security.md, Agents
  bound but not connected).
- `cotty mcp`: an agent with a session binding was told that sessions
  missing from `term_sessions` were not shared and that the person should
  run `cotty share NAME`, also for a session that was shared. The texts
  of `term_sessions`, `not_bound`, `no_session` and the server
  instructions now say that another session needs `cotty agent --session
  NAME` when the agent is started, sharing it is not enough, and name
  only sessions of the agent's own binding (docs/mcp.md).
- `cotty kill` ends a session nobody is attached to without the reattach
  code (issue #19: a terminal closed without noting the code left the
  session impossible to end but by killing its broker, and `cotty new`
  kept refusing the name). The broker allows it to a process it
  classifies as a person, which could end the session with a signal
  anyway, and that connection can do nothing else; reattaching still
  needs the code, and with a person attached `cotty kill` asks for it
  and says why (docs/security.md, Ending a detached session). `cotty new
  --name X` for a name in use says how to attach to or end it, a wrong
  code at `cotty attach` says what to do when the code is lost, and a
  client from another cotty binary than the one that started the
  session names the binary to use instead of "listener pid N runs
  "cotty", not "cotty-test"".
- Attach: after the terminal window changed size, an old copy of the
  status line could stay in the middle of the screen, with its end
  wrapped onto the row below. Terminals that rewrap rows on a width
  change (VTE in GNOME Terminal and Ptyxis, kitty, foot, Konsole) had
  rewrapped the old status row before the client knew the new size, and
  the client only drew the new line at the bottom. The client now
  repaints the whole screen from its copy of the session after a resize
  (as tmux and screen do), keeps the cursor's row when the window gets
  shorter, turns autowrap off while it draws so a line drawn for the old
  width is cut instead of wrapped, and resizes the session to each size
  in order, so several quick changes end at the last one. The status
  line is laid out by priority when it does not fit: what the agent
  typed and other notes go first, the session name and the alerts stay,
  shortened and then cut (docs/broker.md, Status line and hotkeys).
- An agent that `cotty agent` started from a cotty binary the broker does
  not trust (a build in your home directory) was reported as "1
  unconfined agent (not started with cotty agent)". It is still weak,
  and its session binding is still not enforced (the trust rule is
  unchanged), but every report now says why: the status line reads "1
  agent from an untrusted cotty binary" ("1 agent without Landlock" for
  `--allow-no-landlock`), `cotty ls` has an ASSURANCE column (`weak
  (untrusted cotty binary)`), the state has `assurance_reason`, the
  person's status counts weak agents by reason, and the broker log names
  each weak agent with its reason. `cotty agent` warns at start when its
  own binary would not be trusted by sessions, and `cotty doctor` says
  what follows for agents (docs/security.md, Assurance levels).
- Masking: `term_mask` for a configured secret whose value cannot be read
  or put on the list now answers the new error `secret_unavailable`.
  It used to answer `unsupported`, which the MCP server explained as "no
  secret sources are configured", so a refusal in a session older than
  the first secret looked like the session ignored secrets added later
  (it does not: the broker reads secrets.conf again on every term_mask).
  The refusal seen was a value that occurs in its own replacement text
  (`[masked:NAME]`): `cotty secrets add` now refuses such a typed value
  and `cotty secrets check` reports it NOT MASKED.
- `cotty doctor` has an `ssh` line, and docs/confinement.md a paragraph,
  explaining why ssh from a confined agent stops with `Bad owner or
  permissions on /etc/ssh/ssh_config.d/...` (root-owned files appear
  owned by nobody in the agent's user namespace). The agent still gets
  no ssh keys; ssh works in the shared session.
- `cotty new --help` and `cotty attach --help` list the session keys
  behind the `Ctrl-]` prefix.
- `cotty agent` sums up home entries that resolve outside `$HOME` in one
  start note (how many, under which directory) instead of one line per
  entry; `--verbose` prints the per path lines.
- `cotty agent` no longer places an empty `.git` in a project without
  one. Agent tools took the project for a repository (Claude Code opened
  a diff panel that only said "Diff unavailable") while git said it was
  not one. The launcher now watches the project's top directory instead:
  a `.git` the agent creates there is moved aside to
  `.git.cotty-quarantine-XXXXXXXX` and the agent is stopped, as with a
  planted `commondir`. A `git init` you run yourself in the shared
  session while an agent runs is treated the same way; move it back, or
  use `--allow-git-init`.
- Shell integration: the session's bash or zsh (the default shell, or a
  lone `bash` or `zsh` after `--`) loads cotty's hooks, after your own
  startup files as the shell reads them. They print OSC 133 marks (prompt,
  command start, command executed, exit code) and keep command lines
  typed in private mode out of the shell's history list and HISTFILE.
  `COTTY_SHELL_INTEGRATION=0` turns it off. fish is not covered
  (docs/broker.md, Shell integration; docs/security.md, Private mode and
  shell history).
- Private mode: the status line reads `PRIVATE: screen hidden, history
  not covered` while the program in front is not the session's shell
  with the integration (a nested shell, ssh, a REPL).
- Private mode: the command typed after private mode ended, on the
  prompt row drawn during it, no longer reads `[private]`: at an empty
  prompt of the integrated shell the broker has the shell draw its prompt
  again. The row taint itself stays (docs/security.md).
- `term_run` returns as soon as a shell waits at its line editor again
  after the command's output, which the broker reads from the PTY and
  /proc (new `shell.line_editor` and `shell.marks` in the state,
  `output_seq` in `type` and `wait` results). It used to wait for its
  whole timeout without shell integration when the prompt did not match
  its heuristic. OSC 133 marks only add the exit code.
- Agent scope (security, review 2026-12-03): a session whose terminal
  runs an agent (`cotty agent`, `cotty mcp` or a `cotty-agent*` cgroup in
  its process tree, or a process of it that connects as an agent) is out
  of every agent's reach while that agent runs: its agent endpoint is
  removed, agent connections are closed and new ones get `agent_host`,
  and what the terminal shows meanwhile reads `[private]` afterwards. An
  agent could read the session it ran in (its own conversation and
  permission prompts) and type into it, and other agents could type into
  an agent CLI's input box. It is not private mode: the shell
  integration's private state does not change, so your commands around
  the agent stay in the history, and the prompt drawn when the agent
  exited is drawn again at an empty prompt, as after private mode.
- `cotty agent --session NAME` (repeatable) and `--all-sessions`: the
  sessions a confined agent may use. Without them the agent reaches no
  session (breaking: add `--session` to existing `cotty agent` command
  lines). The broker reads the binding from the agent's init stage, which
  the agent cannot change, and answers `not_bound` for other sessions
  (also to `info`, so `term_sessions` does not list them). Agents started
  without `cotty agent` are not bound; `--require-confined` keeps them
  out.
- Agent input is refused with `key_pending` while the shell's line
  editor waits for the next key of a sequence the person (or another
  agent) started: Esc, C-x, C-], Esc C-] or a numeric argument. The
  agent's first byte finished that sequence: `echo` reached the shell as
  `cho` after the person's Esc, or after `Ctrl-]` `Ctrl-]`, which sends
  readline's character search. The status line shows `Esc pending (^C)`.
- Status line: with more than one agent attached it names the agent that
  typed (`agent claude 4242> make test`); it shows `runs an agent: hidden from
  agents` while the session hosts one.
- Protocol (additive): error codes `agent_host`, `not_bound`,
  `key_pending`; status fields `agent_label`, `key_pending`,
  `hosts_agent`; audit event `agent.host`.

- Confirm policy: agent text may no longer hold any `!`. A `!` before a
  blank, `=` or `(` was allowed, and the editing keys agents keep turned
  it into a history reference afterwards (`echo ! `, Backspace, `-2`):
  with Space bound to magic-space the shell drew the command before last,
  one typed in private mode included, on the screen without an Enter.

- Build: go.mod names Go 1.27.4 (CI builds with that line); the CI
  actions are pinned by commit SHA, and Dependabot proposes Go module
  and action updates weekly.
- `cotty agent` refuses a kernel without Landlock (ABI 0) unless given
  `--allow-no-landlock`; it used to start the agent without Landlock and
  the session still reported it `confined`. Sessions now report every
  agent `weak` on such a kernel, and `cotty doctor` says so.
- Assurance: an agent is `confined` only when the broker sees that the
  trusted cotty binary built its confinement (pid 1 of its pid namespace
  runs cotty agent's init stage, and the agent is in that namespace's
  user namespace and mount view with no_new_privs and seccomp). Its own
  user namespace (`unshare -U`), a `cotty-agent*` cgroup or a guard tag
  no longer raise the level, so they no longer pass `--require-confined`
  or hide the red warning. Agents under the guard without layer 2, peers
  whose pid the broker cannot see, and every agent while the cotty binary
  is writable by the user now read `weak`.
- Confirm policy: agents may no longer press Tab or BTab (completion ran
  project files such as `./configure --help` and Makefile `$(shell ...)`
  in your shell before any approval), Up, Down, PgUp or PgDn (they
  recalled commands typed in private mode), nor type tabs, history
  expansion (`!`, `^`) or, outside a UTF-8 locale, bytes above 0x7f
  (Meta keys for readline). Left: text, held Enter, Backspace, Delete,
  Space, Left, Right, Home, End and C-c (docs/broker.md, Confirm policy).
- Docs: private mode does not keep a command out of the shell's history;
  README and docs/broker.md say so where private mode is described.
- The pts exception list lapses with cotty-guard's daemon: a clean stop
  empties it in the kernel, and the programs stop honouring it once the
  daemon's heartbeat is 90 s old, so a listed pinentry is refused while
  no daemon can tell the broker to light the lock.
- The exception lock names the program's parent: `LOCK pinentry-curses
  (exception, for gpg-agent)`; a parent that is a job the agent started
  marks it `(started by agent)`.
- Without the guard (or while its daemon cannot answer), the broker
  looks for a process outside the session that holds the session pts
  while a job reads with echo off, and lights the lock for it (`outside
  the session, for PARENT`, never green), holding agent input.
- A broker in another pid namespace than the guard, and a broker newer
  than its daemon (unknown `pts-exception`), log that once.
- Docs: the plain pinentry-protocol path (any process of the user that
  is not an agent can run the listed pinentry against the session pts
  and read the PIN), the Yama `ptrace_scope` sentence, and the
  `--allow-socket` on gpg-agent caveat.
- GPG: loopback pinentry (`pinentry-mode loopback`) is documented and
  tested; the lock lights for it, `git commit -S` included.
- cotty-guard reads a pts exception list (`/etc/cotty/guard-exceptions.conf`,
  root-owned, absent means none): a listed executable such as
  `pinentry-curses`, started outside the session and outside any agent,
  may open the session pts; the use is logged and audited, and the lock
  reads `LOCK pinentry-curses (exception)`. The guard's map layout gains
  two maps (replaced, not migrated, on upgrade); protocol version 5.
- Upgrade note: the first upgrade to a guard that keeps the record of
  each broker's executable locks out sessions whose broker started
  under the previous guard, once: their clients fail closed after the
  package replaces the installed cotty.
  End those sessions before upgrading; later upgrades keep running
  sessions reachable (docs/security.md, Known limits, The guard).
- A `protect` file that is a symbolic link (GNU stow, chezmoi's symlink
  mode) stays read-only inside, at the link and at its target; a
  `protect` directory that is a link refuses the start.
- `home.hide` directories are covered after the home links are made and
  fail closed; nothing is created through an `rw` entry that is skipped.
- The raw-mode re-check of the foreground group no longer walks `/proc`
  at every poll of an idle shell prompt.
- The reattach code is never handed out between its use and its
  replacement.
