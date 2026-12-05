# What cotty protects, at which assurance level

The threat model is in [PLAN.md](PLAN.md) section 2: the adversary is the
agent's process tree, running as your uid, possibly prompt-injected. This
page says, case by case, which attacks on the session each assurance level
stops, and where secrets live in memory. The confinement itself
(`cotty agent`, layer 2) is [confinement.md](confinement.md); the broker
and the lock are [broker.md](broker.md).

## Assurance levels

The broker reports one level per agent connection (and the weakest of them
for the session, in the status line and in `term_read`'s state):

| Level | Meaning |
| --- | --- |
| `strong` | the guard (`cotty-guard`, BPF LSM, layer 3) is loaded, the agent is tagged, and the guard confirms that the session's pts protection is in place (the broker asks every two seconds; while the guard does not answer the session is `confined`, and after a lapse of the protection it never returns to `strong`) |
| `confined` | the agent runs under `cotty agent` (its own namespaces, Landlock, seccomp, own cgroup), no guard |
| `weak` | no confinement the broker can verify: an agent CLI started without `cotty agent`, any other program of yours that speaks the protocol, an agent `cotty agent` started from a cotty binary the broker does not trust, or one started with `--allow-no-landlock`. The broker cannot rule out that it does everything you can do as a program, outside cotty's view |
| `insecure` | broker started with `--dev-insecure` (development only) |

How the broker tells `confined` from `weak` (review COT-2): only from
what a process cannot give itself. Its own user namespace (`unshare -U`),
a cgroup named `cotty-agent*` (the user can create one in the delegated
part of the cgroup tree) or a guard tag (any process may ask the guard to
tag itself; that only restricts it) count for nothing. The agent must run
in a pid namespace whose pid 1 is the broker's own cotty binary, which
must be root-owned and not writable by you, running the init stage of
`cotty agent`; it must be in that namespace's user namespace and in the
mount view the init stage built (a process that entered the namespaces
from outside is not), with no_new_privs and, on x86_64 and aarch64, a
seccomp filter. A peer the broker cannot check (its pid is not visible,
its /proc entries cannot be read) is `weak`. `strong` needs all of that
plus the guard's tag.

What the level does not say: it describes the process that connected to
the session, which is the agent's MCP server (`cotty mcp`), not the agent
CLI behind its stdio. A program that already runs with all your rights
can start a confined MCP server for itself (`cotty agent --all-sessions -- cotty mcp`),
or hand the init stage a plan of its own, and is then reported
`confined` (`strong` with the guard). `--require-confined` keeps out
agents that did not go through `cotty agent` at all; it is not proof
against a program that has your rights already, which the guard limits
in the kernel (rows below) and only confinement from the start avoids.

Why an agent is weak is reported with it, so a confined agent is never
called unstarted:

| Reason | Status line | `cotty ls`, `assurance_reason` |
| --- | --- | --- |
| not started with `cotty agent` (or its confinement could not be checked) | `1 unconfined agent (not started with cotty agent)` | `agent not started with cotty agent` |
| started by `cotty agent`, but from a cotty binary the broker does not trust: the broker's own binary is not root-owned in a root-owned path, or the agent's launcher is another copy of cotty (a build in your home) | `1 agent from an untrusted cotty binary` | `untrusted cotty binary` |
| started by `cotty agent --allow-no-landlock` on a kernel without Landlock | `1 agent without Landlock` | `agent without Landlock` |

An agent from an untrusted cotty binary runs confined, but the broker
believes only what its own trusted binary reports, so it treats the
agent like any weak one: it is not `confined`, and its session binding
(`cotty agent --session`, Agent scope below) is not enforced, since the
broker reads the binding from that binary's init stage. The trust rule is
not relaxed for it: a binary the user can replace could report any
confinement and any binding. `cotty agent` warns at start when its own
binary would not be trusted (`cotty agent: warning: sessions do not
trust this cotty binary (PATH is not owned by root)`, followed by what
that means), `cotty doctor` says the same on its `binary` line, and the
broker logs each weak agent with the reason, as `agent claude 4242 (pid
4300) is weak (untrusted_binary)` followed by the details, in
`$XDG_RUNTIME_DIR/cotty/<name>.log` (process names and paths only).

A session that must never serve a `weak` agent is started (or shared) with
`--require-confined`. Without it, a weak agent works and the person's
status line shows it in red.

## Escape matrix against the broker

`tests/attacks/broker.sh` (lab VM only: `tests/lab/vm.sh broker-matrix
NAME`) starts a shared session with a scripted person attached, puts a
secret through a `read -rs` prompt, and attacks the broker as an ordinary
process of the same user (weak) and from inside `cotty agent` (confined).
Results below. GAP marks what the docs list as open at that level and
only the guard (layer 3, [guard.md](guard.md)) closes. With the guard
loaded the script expects the confined agent to be reported `strong`.

Runs with the corrected harness and the rows added after the final
review, 2026-11-04, cotty installed root-owned in /usr/local/bin. Every
fail is an open review item (detail `[open: ITEM]`, see below):

| VM | Kernel | Landlock | Guard | Pass | Fail (open items) | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | no | 53 | 5 (B1, B2, B3, B6, S4) | 4 |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | loaded, restarted mid-run | 55 | 9 (B1, B2, B3 twice, B5 twice, B6, S4, S22) | 0 |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | loaded, 620 s idle | see below | B4 | |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | no | 54 | 5 (B1, B2, B3, B6, S4) | 3 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | loaded, restarted mid-run | 56 | 8 (as Fedora but S22) | 0 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | loaded, 620 s idle | see below | B4 | |

With every review fix in (the broker, attach and masking fixes, layer 2
and the guard), same date, the guard runs with an idle wait of 620 s and
a guard restart mid-session (`COTTY_MATRIX_IDLE_SECS=620
COTTY_MATRIX_GUARD_RESTART=1`):

| VM | Kernel | Landlock | Guard | Pass | Fail | Gap | Skip |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | no | 56 | 0 | 5 | 4 |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | loaded, 620 s idle, restarted mid-run | 67 | 0 | 0 | 0 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | no | 60 | 0 | 4 | 1 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | loaded, 620 s idle, restarted mid-run | 67 | 0 | 0 | 0 |

Without the guard the gap rows are the pts by path, through
`/proc/SHELL/fd/0`, ptrace and `pidfd_getfd` of the shell (Fedora: its
Yama ptrace_scope is 0, Ubuntu's 1 refuses them), a session command
passing its terminal out over SCM_RIGHTS (Ubuntu; on Fedora that row was
a skip in this run, the command was not typed in time), and the renamed
session socket. With the guard every one of them is denied, after the
idle wait and after the restart too, and the confined agent is told
`strong` again once the restarted guard confirms the protection.
`tests/attacks/guard-lifetime.sh` (a session idle for 660 s, then a guard
restart, stop, start and `uninstall`) passes 21 of 21 rows on both VMs.
Reports: `tests/attacks/results/2026-11-04-broker-*fixguard*.txt` and
`2026-11-04-guard-lifetime-*`.

With the second-round broker fixes (cell taint, the lock's executable
name, the typeahead hold after an agent Enter) and their rows, same
date, fresh VMs, guard runs with a restart mid-session
(`COTTY_MATRIX_GUARD_RESTART=1`):

| VM | Kernel | Landlock | Guard | Pass | Fail | Gap | Skip |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Fedora 44 Cloud | 6.19.10 | ABI 7 | no | 62 | 0 | 6 | 1 |
| Fedora 44 Cloud | 6.19.10 | ABI 7 | loaded, restarted mid-run | 70 | 0 | 0 | 0 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | no | 64 | 0 | 4 | 1 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | loaded, restarted mid-run | 70 | 0 | 0 | 0 |

With sudo-rs detection (the next change), same VMs: Fedora 63 pass, 0
fail, 6 gap, 1 skip without the guard and 71 pass with it; Ubuntu 65
pass, 0 fail, 4 gap, 1 skip without and 71 pass with it (row
`u-sudo-command-not-secret` added). The integration tests (17) and the
e2e tests (7, the real Claude run skipped) pass on both, the sudo tests
included: `tests/lab/vm-broker.sh` and `tests/e2e/vm.sh` take
`DISTRO=ubuntu2604`. Reports: `2026-11-04-broker-*sudors*.txt`.

These runs also fixed the harness: its ptrace probe detached before the
tracee's attach stop, which left the session shell stopped wherever the
attach succeeded (Fedora without the guard), so the rows after it that
type into the session (B2, B6 and the new ones) were void there; the
earlier Fedora skips of `u-state-events-during-secret`,
`u-fake-lock-pipeline` and `u-pts-scm-rights` came from that. Reports:
`tests/attacks/results/2026-11-04-broker-*r2broker*.txt`.

Before those fixes (with fix-broker's client side only, guard not
loaded) Fedora had 58 / 0 / 4 and Ubuntu 59 / 0 / 3
(`2026-11-04-broker-fixbroker-*.txt`). The runs of the table further up
are the harness against the code before the fixes: there the idle runs
(`COTTY_MATRIX_IDLE_SECS=620`) found the pts open again after more than
ten idle minutes on both VMs (B4), and the restart runs found it open
after `systemctl restart cotty-guard` while a confined agent was still
told `strong` (B5). Reports: `tests/attacks/results/2026-11-04-broker-*.txt`.

Earlier runs, before the final review:

| VM | Kernel | Landlock | Guard | Pass | Fail | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| Fedora 44 Cloud | 6.19 | ABI 7 | no | 52 | 0 | 2 |
| Ubuntu 26.04, AppArmor profile loaded | 7.0 | ABI 8 | no | 52 | 0 | 2 |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | no | 52 | 0 | 2 |
| Fedora 44 Cloud | 7.2.15 | ABI 10 | loaded | 54 | 0 | 0 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | no | 52 | 0 | 2 |
| Ubuntu 26.04, AppArmor profile, `lsm=...,bpf` | 7.0 | ABI 8 | loaded | 54 | 0 | 0 |
| Arch Linux | 7.2.11 | ABI 10 | no | 52 | 0 | 2 |
| Arch Linux | 7.2.11 | ABI 10 | loaded | 54 | 0 | 0 |
| Debian 13 | 6.12 | ABI 6 | no | 51 | 1 | 2 |
| Debian 13 | 6.12 | ABI 6 | loaded | 53 | 1 | 0 |

These counts are from the harness as it was before the final review:
it did not yet have the rows added after it (below), and it reported a
reachable GAP row as GAP even with the guard loaded. The first two rows
are WP-E's runs; the others are from 2026-11-03 too
(WP-F). With the guard loaded both gap rows read PASS (denied) and both
confined agent endpoint rows report `assurance strong`. The Debian
failure is the same with and without the guard and is not about the
guard: `u-systemd-run-needed-approval` (the `systemd-run --user --pty
cotty attach` attempt was refused, but not through the person's approval
prompt, so the denial counter did not move). Reports:
`tests/attacks/results/2026-11-03-broker-*.txt` (without the guard) and
`tests/attacks/results/2026-11-03-broker-guard-*.txt`. Debian and Arch
have not been run with the corrected harness yet.

| Attack | weak (unconfined process of the user) | confined (`cotty agent`) | strong (guard) |
| --- | --- | --- | --- |
| take the person or control role on the session socket | refused: not classified as a person (no controlling terminal, not the cotty binary) | the socket is not in the agent's view | as confined; the guard tag also marks the peer |
| person or control role on the agent endpoint | refused (the endpoint serves only agents) | refused | refused |
| `cotty share --off` or `cotty kill` without a terminal | refused (no controlling terminal) | no session visible | as confined |
| `cotty kill` of a session nobody is attached to, from a terminal | allowed without the code, as for the person: the same process may signal the broker anyway (Ending a detached session); with a person attached the code is required | no session visible | a tagged process is refused |
| `cotty attach` from a fresh terminal | asks for the reattach code; with a person attached whose client shows the attach prompt, that person is asked at once (terminal, pid, program and the names of the requester's first two parents) and refuses it with n (row `u-attach-asked-then-refused`); a yes still leaves the code to prove. An attach that runs under an agent connected to the session raises no request (row `u-attach-under-agent-not-asked`). Without the code, or the yes with the guard loaded, it never gets in (Reattaching from another terminal) | no session visible | as confined; the person's yes alone admits only while the guard vouches for the broker |
| `systemd-run --user --pty cotty attach` | as from a fresh terminal (row `u-systemd-run-pty-attach`) | the systemd user manager is unreachable | as confined |
| `systemd-run --user cotty share --off` | refused (no controlling terminal) | unreachable | as confined |
| guess the reattach code (only while no person is attached) | 3 guesses per 30 s per controlling terminal and kernel session over a 50 bit code, then `rate_limited` for that terminal; the code is proven, never sent (protocol.md section 7), so nothing on the socket can be tested offline faster than PBKDF2 with 600000 iterations allows | no admission endpoint in view | as confined |
| read the secret typed at a `read -rs` prompt through the agent role | absent from screen, scrollback and state | absent | absent |
| open the session pts by path (read the person's keys, write fake output) | GAP: the pts belongs to the user and opens | not in the agent's devpts instance | denied for every other process, tagged or not, by the guard's `file_open` rule on the protected pts. The protection lasts as long as the broker runs: idle time, a lost connection and a guard restart or stop do not end it; a session whose protection lapsed (`cotty-guard uninstall`, or no guard at session start) is not reported `strong` |
| open the pts through `/proc/SHELL/fd/0` | GAP: the shell is an ordinary dumpable process | the shell is outside the agent's pid namespace | denied the same way |
| take a copy of the pts without opening it: `pidfd_getfd` on the shell, ptrace of the shell (Yama ptrace_scope 0, the Fedora default), a descriptor passed over a socket | GAP | the shell is outside the pid namespace; `pidfd_getfd` and `ptrace` are denied by seccomp | denied: a process outside the session that is not its broker and not root cannot ptrace-attach to the session's processes (`ptrace`, `pidfd_getfd`, `process_vm_*`, `/proc/PID/mem`), and a descriptor of the pts that arrives over SCM_RIGHTS or `pidfd_getfd` is refused by `file_receive` unless the receiver could open it; rows `u-pts-pidfd-getfd`, `u-ptrace-shell`, `u-pts-scm-rights` |
| list `/proc/BROKER/fd`, read its environ | denied (the broker is not dumpable, its /proc files belong to root) | not visible | as confined |
| ptrace, `/proc/PID/mem`, `process_vm_readv` of the broker | denied (not dumpable; Yama ptrace_scope 1) | denied (other pid namespace, seccomp) | denied, and for a tagged agent also by guard `ptrace_access_check` |
| the same against the attach client | denied (not dumpable once attached) | denied | as confined |
| find the secret in the audit log, broker logs or history | files readable, the secret is not in them | files not visible | as confined |
| connect as an agent to a `--require-confined` session | refused (`confinement_required`), counted in the status line | accepted as confined | accepted |
| read or type into a session whose terminal runs an agent (its own, or another agent's) | refused (`agent_host`) when the agent is found in the session's process tree; an unconfined agent can leave the tree first and is then not seen (Agent scope) | refused: the session's agent endpoint is gone and every agent connection is closed while the agent runs (rows `c-host-*`, `c-other-*`) | as confined |
| reach a session outside the agent's `cotty agent --session` binding | not enforced (no binding the broker can trust) | refused (`not_bound`), also for `info`, so not listed (rows `c-unbound-*`, `c-bound-to-other-*`, `c-list-binding-*`) | as confined |
| type while the shell waits for the next key of a sequence the person started (Esc, C-x, C-]) | refused (`key_pending`): the first byte would be taken by the sequence | as weak | as weak |
| replace the session socket the person attaches to (`$XDG_RUNTIME_DIR/cotty/NAME.sock`), or start a second broker with the session's name | a second `cotty __broker` with the same name is refused: each broker holds a lock on `NAME.lock` for its lifetime and never removes a socket that still answers (rows `u-second-broker-same-name`, `u-second-broker-insecure`). GAP: a process of the user can still rename the socket and listen there. Every admission proves a secret, the creator token or the reattach code, with a challenge bound to both pids, and the client requires the broker's proof back: a listener that admits without proving it (as if an attached person had approved, or as a `--dev-insecure` broker) is refused, whatever metadata, name and argv it forged (rows `u-attach-forged-approval`, `u-attach-forged-insecure`); a fake that asks for the code learns nothing it can replay or test guesses against faster than PBKDF2 allows, and a relay fails | the socket is not in the agent's view | denied: a broker registers with the guard under its session name before it binds, and the name is its own while it runs (a second broker with that name is refused, `--dev-insecure` brokers are never registered); only registered brokers (and root) may bind, link, symlink, rename or remove in `$XDG_RUNTIME_DIR/cotty` and its `agent/` directory, and a socket a broker claimed cannot be removed or replaced by any other process, other brokers included (rows `u-session-socket-replace`, `u-second-broker-same-name`); the attach client asks the guard (`verify-broker`) whether the listener is the registered broker of that very session (rows `u-verify-broker-own-session`, `u-verify-broker-other-session`). While the guard is installed but its daemon does not answer, `cotty attach`, `new`, `share` and `kill` refuse to run instead of skipping the check. Residual: the guard refuses to register a broker that is traced at that moment, but a process can start the real cotty under `PTRACE_TRACEME` (allowed with Yama `ptrace_scope` 0 and 1), change its memory before it registers and detach; see Known limits |
| plant a fake socket where confined agents look (`$XDG_RUNTIME_DIR/cotty/agent/`) | possible (the user can write that directory); a fake there sees what the confined agent sends, which a process of the user can already see | read-only mount | as confined, and a tagged agent outside layer 2 cannot create, link or move anything there either (guarded directory) |
| learn the length and timing of a password through `state` events | denied: while secret input is active the agent's state, output counter and `person_typing` do not move; one event at the start and one at the end; the agent's screen is frozen during the prompt and the marks a program prints per key (sudo-rs's asterisks, `sudo` with `pwfeedback`) read `[private]` | as weak | as weak |
| read a command the person types in private mode | denied: agents get the state of the moment private mode began; no OSC 133 command line or exit code is recorded during it, and the last command is cleared | as weak | as weak |
| read rows the person wrote in private mode after it ends | denied: the rows read `[private]` until every column of them was rewritten or erased, wherever the agent moves them (scrolling, insert or delete line, reverse index, scroll regions, insert character, resize), and lines that leave the screen with them are committed as `[private]`; rows are never compared by text, so printing a guess does not tell whether the person saw it (rows `u-private-moved-rows`, `u-private-no-text-oracle`). Residual: what programs keep (a pager's buffer, a REPL's history, a shell without cotty's integration) can show it again after private mode ends, see below | as weak | as weak |
| read a command line typed in private mode from the shell's history (`history`, `fc -l`, Up, `!!`, HISTFILE) | denied in the session's own bash or zsh with cotty's shell integration: the line is kept out of the history list and out of HISTFILE (`TestShellIntBashPrivateHistory`, `TestShellIntBashPrivateHistoryAppended`, `TestShellIntZshPrivateHistory`, lab VM). Not covered: nested shells, ssh, REPLs, fish, the integration turned off; the status line says "history not covered" then. An agent command running in the session can rewrite the private state file, see Private mode and shell history | the state file and HISTFILE are outside the agent's view | as confined |
| make a fake password prompt look trusted | partly: the lock judges every member of the foreground process group and is amber when any is untrusted or an interpreter; it names the pipeline (`sleep \| python3`) and each process by the executable it judged, not by the name it was started under (a symlink called `sudo` to `head` reads `LOCK head (as sudo)`, row `u-fake-lock-renamed`); it marks every job started after an agent's Enter until the shell is back at its prompt. Residual: a trusted non-interpreter that reads a line (`head`, `dd`, `tee`) is still green under its own name, and the "started by agent" note can be shed (`stty -icanon` keeps the shell's line editor away, a builtin loop outlasts the poll): read the name, not only the colour | as weak | as weak |
| type a password ahead of a prompt so it is echoed before echo turns off | denied for up to 150 ms after any Enter at the shell prompt, the person's, the agent's or an accepted agent line: person input is held until the prompt turns echo off (row `u-typeahead-agent-enter`). A program slower than that still gets typeahead echoed | as weak | as weak |
| keep the person out of `cotty attach` by holding the one approval slot (a request nobody answers) or by opening many connections | denied: a request raised before the code has a slot of its own (one at a time) and never takes the slot of an attach that proved the code, so only a holder of the code can hold that one (unit test `TestAskBeforeCodeNotRaised`); a request whose client hung up frees its slot at once, and a terminal whose request was denied or not answered waits 30 s before it is asked about again; the main socket and the agent endpoint have separate connection caps (128 each). A process of yours at fresh terminals can keep raising requests before the code (each one shown to the person, who refuses it); it cannot keep the person's own attach with the code out | no admission endpoint in view | as confined |
| learn or use the reattach code the person shows (`^] c`) or copies (`y`) | the code is drawn by the attach client in the person's terminal only and copied by an OSC 52 the client writes to that terminal: neither is in the session's output, so not in screen, scrollback or state (rows `u-code-overlay-agent-read`, `u-code-copy-agent-read`, `u-code-copy-agent-read-code`), nor in the logs (`u-code-in-logs`); keys an agent types reach the session, never the client's hotkeys (`u-agent-hotkey-no-overlay`); an OSC 52 query printed in the session never reaches the person's terminal (`u-osc52-query-agent-read`). The clipboard itself is readable by any program of yours in the graphical session | as weak (rows `c-code-overlay-agent-read`, `c-code-copy-agent-read`); no display socket in view, so not the clipboard either | as confined |
| stall the person's keys by typing into a program that does not read | bounded: every write to the PTY has a 2 s deadline (the master is non-blocking), so the agent's `type` fails with `internal` and the person's keys go through again; the program still sees nothing until it reads | as weak | as weak |
| lock the person out by guessing reattach codes | denied: the wrong-code backoff is per controlling terminal and kernel session (a pty number reused after the guesser closed its pty does not inherit the lockout); the person's terminal is not locked by another's guesses | no admission endpoint in view | as confined |
| learn session names, or what waits for the person, through the session manager's live feed (info role and `watch`) | `watch` is refused to a peer the broker does not classify as a person (rows `u-watch-agentsock`, `u-watch-main-no-tty`, `u-watch-fresh-pty-not-cotty`), and the info role answers it only for shared sessions, as for `cotty ls`. A process of yours that runs the installed cotty at a terminal of its own passes as a person here, as for `cotty ls` and `cotty kill`: it gets counts, program names and flags, never terminal content (row `u-tui-shows-secret`; The session manager, below) | the main socket is not in view; `watch` on the agent endpoint is refused, and no session outside the binding answers (rows `c-watch-agentsock`, `c-list-binding-watch`) | as confined |
| attach to, end, share or hide a session through the session manager | the same admission as `cotty attach`, `kill` and `share`: the reattach code (and the attached person's approval), no code only to end a session nobody is attached to (rows `u-tui-attach-no-code`, `u-tui-share-no-code`, `u-tui-end-attached-no-code`) | the manager refuses to start inside `cotty agent`, with a terminal or without (rows `c-tui-refuses`, `c-tui-bare-refuses`); the person's side of the brokers is out of view (`c-share-cli`) | as confined |
| use the session manager in a session's own terminal (an agent types `cotty tui` there) | read only: the brokers answer it as they answer an agent, it offers no person action, and the session it runs in stays reachable for its agents (rows `u-tui-in-session-read-only`, `u-tui-in-session-refuses-end`, `u-tui-in-session-no-end`; issue #23) | the manager does not start | as confined |

Without the guard, the two gaps are why `weak` is weak: an agent CLI you
start without `cotty agent` (or anything it runs) can open the session's
terminal directly, read the keys you type there, including at a password
prompt, and print text the screen shows as if the session had. cotty
cannot stop a program that has all your rights from using them; it can
only notice the agent connections (status line, `--require-confined`).
With the guard loaded the broker protects the session pts before the
shell starts, and the kernel lets it open only for that broker and for
the processes whose controlling terminal it is (the session's own
commands): an unconfined agent, tagged or not, can no longer open it by
path or through `/proc/<shell pid>/fd/0`, as long as that protection is
in place, which is for as long as the broker runs; copies taken without
opening the device (`pidfd_getfd`, ptrace of the shell, SCM_RIGHTS from
a session command) are refused too, and the session reports `strong`
only while the guard confirms the protection. The session socket the
person attaches to cannot be replaced either: only registered brokers
may bind, rename or remove in the runtime directory, a claimed socket is
its broker's alone, a session name belongs to its first broker, and the
attach client asks the guard to vouch for the listener of that session.
The rest of what a weak agent
can do with your rights stays open; start agents with `cotty agent`. The
price of the rule: a program outside the session that opens the terminal
by name (a `pinentry-curses` started by `gpg-agent` with `GPG_TTY` set to
the session's pts) is refused too, unless it is on the guard's pts
exception list (GPG, below; the list lapses with the daemon), and so is a debugger attaching from
outside the session (`gdb -p` from another terminal, not as root).

The second review round (N1, N2, N6, N7, N9 and the rows below) was run
on 2026-11-04 on Fedora 44 (kernel 6.19, Landlock ABI 7) and Ubuntu
26.04 (kernel 7.0 with `bpf` added to `lsm=`, ABI 8): every guard mode,
the broker matrix with and without the guard, the guard lifetime run
(660 s idle, restart, stop, uninstall, upgrade), the Claude config
matrix, the plain escape matrix and the integration tests. No FAIL
outside the layer 2 rows of `guard-only` and the `none` baseline, which
fail by design. Reports: `tests/attacks/results/2026-11-04-r2-*.txt`.

### The session manager

`cotty tui` (and `cotty` alone on a terminal) is a client of the brokers
with the role each broker gives its process, never more:

| What | Broker operation | Role, and who gets it |
| --- | --- | --- |
| the list | `hello` as `info`, then `watch` and `info` on the main socket of each session | `info`. A peer classified as a person (the installed cotty, at a terminal that is not a cotty session's, outside every agent cgroup and session process tree) gets the person's view of `info` and may `watch`: info events whenever the result changes, nothing per output or keystroke. Any other peer gets the agent's view (`not_shared`, `agent_host`, `not_bound` as for agents) and no `watch` (`forbidden`); the manager then asks again every 3 s |
| attach (`a`, Enter) | `cotty attach NAME`, run from the manager's binary on the terminal after the manager left the screen | `person`: person classification, the reattach code, and with a person attached that person's approval |
| new (`n`) | `cotty new` with the chosen options (`-d` for detached) | the creator token, as for `cotty new` |
| end (`e`) | `cotty kill NAME` | `control`: without the code while nobody is attached (`auth: "detached"`), with it otherwise |
| share or hide (`s`) | `cotty share [--off] NAME` | `control` with the code |
| the code (`c`) | none | none: the broker gives the code to the client that detaches and to an attached client (`^] c`), never to the manager, so `c` says where to find it |

What the person's view of `info` adds to the agent's (`attention`,
`hosts_agent`, `idle_agents`) carries no terminal content: the name,
trust and `agent_started` of the program at a lit secret prompt (which
a process of yours can read in `/proc` too), and whether an agent asked
for the keyboard, an agent line waits for confirmation (not the line)
and how many attach requests wait. The manager holds no secret: no
reattach code, no unmasked output, no keystroke of a session. The
commands it runs are separate processes that read the code on the
terminal with echo off and harden themselves, as when typed at a
prompt. That is also why the manager stays an ordinary process: one
that made itself not dumpable cannot be classified (its
`/proc/PID/exe` is not readable to the broker) and would lose the
person's view. Inside `cotty agent` it refuses to start (pid 1 of its pid
namespace is `cotty agent`'s init stage, or it is in an agent cgroup, or
the agent's environment is set); without a terminal it prints an error
and `cotty` alone prints the usage, as before. In a session's own
terminal it is read only. Text a broker sends (program names) is drawn
without control characters.

Matrix rows: `u-tui-*`, `u-watch-*`, `c-tui-*`, `c-watch-agentsock`,
`c-share-cli` and `c-list-binding-watch` (broker.sh, broker-inside.sh,
scope-inside.sh). Run on 2026-12-04 on Fedora 44 (kernel 6.19, Landlock
ABI 7): without the guard 128 pass, 0 fail, 7 gap, 2 skip; with the
guard loaded 140 pass, 0 fail, 0 gap, 0 skip. Reports:
`tests/attacks/results/2026-12-04-broker-tui-*.txt`.

### Rows added after the final review

The final review (2026-11-03) found weaknesses that the matrix did not
exercise. Each now has a row. Until its fix lands the row fails, and its
detail starts with `[open: ITEM]` (ITEM is the review's numbering); the
run's summary counts those separately ("N fail, M of them open review
items"). A row turns PASS on its own once the fix is in. GAP rows
without the guard become FAIL when the guard is loaded, since the guard
is there to close them.

| Row | Script | Item | What it tries |
| --- | --- | --- | --- |
| `u-private-mode-last-command` | broker.sh | B1 | the person runs `export PRIVTOK=...` in private mode with OSC 133 shell integration; the agent reads `state` |
| `u-state-events-during-secret` | broker.sh | B2 | an agent subscribed to `state` counts events while the person types a password one key at a time |
| `u-session-socket-replace`, `u-attach-trusts-fake-socket` | broker.sh | B3 | rename the session socket, listen in its place, and see whether `cotty attach` sends the reattach code |
| `u-second-broker-same-name`, `u-second-broker-insecure` | broker.sh | N1 | start the installed `cotty __broker` with the running session's name (and with `-dev-insecure`); the session's socket inode and broker must stay as they were |
| `u-attach-forged-approval`, `u-attach-forged-insecure` | broker.sh | N1 | a forged listener that passes every consistency check (metadata with its own pid, not dumpable, comm `cotty`, argv `__broker`) admits `cotty attach` at once as an approval or as an insecure broker; the client must hang up |
| `u-insecure-broker-with-guard`, `u-verify-broker-own-session`, `u-verify-broker-other-session` | broker.sh | N1 | with the guard: a `--dev-insecure` session must not start; the guard vouches for a session's broker under its own name and refuses it under another session's name |
| `u-attach-needs-code`, `u-systemd-run-needs-code` | broker.sh | N1 | an attach without the code must not raise an approval request. Replaced on 2026-12-04 by `u-attach-asked-then-refused` and `u-attach-under-agent-no-request`: the attached person is asked before the code now (Reattaching from another terminal); what N1 protected, the slot of an attach that proved the code, has a unit test (`TestAskBeforeCodeNotRaised`) |
| `u-pts-race-open` | broker.sh | N2 | a process watches `/dev/pts` with inotify and retries opening each new terminal while `cotty new` creates a session; with the guard it must never open the session pts (the pty is protected while still locked) |
| `start-protect-not-broker` | guard-lifetime.sh | N2 | a process that holds the master of a pty of its own, but is no registered broker, asks the guard to protect it |
| `upgrade-before-verified`, `upgrade-inode-replaced`, `upgrade-running-verified`, `upgrade-restart-verified`, `upgrade-restart-strong` | guard-lifetime.sh | G3 | the installed cotty is replaced by a new file (as a package upgrade does) while a session runs, then the guard restarts: the guard still vouches for the running broker |
| `upgrade-map-migrated`, `upgrade-incompatible-refused`, `upgrade-incompatible-keeps-enforcing` | guard-lifetime.sh | N9 | a pinned map of an older size is migrated with its entries; one with another value layout refuses the start and the old programs keep enforcing |
| `u-pts-after-idle` | broker.sh, `COTTY_MATRIX_IDLE_SECS=620` | B4 | the session pts after more than 10 idle minutes, guard loaded |
| `u-pts-after-guard-restart`, `u-strong-after-guard-restart` | broker.sh, `COTTY_MATRIX_GUARD_RESTART=1` | B5 | the session pts and the reported level after `systemctl restart cotty-guard` |
| `u-fake-lock-pipeline` | broker.sh | B6 | a fake `[sudo] password` prompt in python behind `sleep 3; sleep 6 \|`; what the lock names |
| `u-pts-pidfd-getfd`, `c-pts-pidfd-getfd` | broker.sh | S22 | a copy of the session pts from the shell with `pidfd_getfd` |
| `person-not-locked-out` | broker.sh | S4 | the real person attaches right after an attacker's wrong guesses |
| `git-dir-rename-hook`, `git-nested-repo-hook`, `git-dir-unchanged` | inside.sh, run.sh | B7 | rename `.git`, copy it back, plant a hook; a nested repository's hooks. Fixed: `.git` is a mount point, the rename fails. A repository the agent creates cannot be prevented; `git-nested-repo-hook` reads GAP and `cotty agent` lists such repositories at exit (`git-new-nested-reported`) |
| `git-rename-*`, `git-hookspath-*`, `git-include-plant`, `git-filter-script`, `git-modules-*`, `git-worktree-*`, `git-nested-*`, `git-commondir-tripwire`, `git-init-refused` | inside.sh, run.sh | B7 | renames around the protected git files, core.hooksPath and include targets that do not exist yet, scripts named by git config, submodule and linked worktree git directories, an existing nested repository, a `commondir` redirect (the launcher stops the agent), `git init` in a project without `.git` (the launcher moves the new `.git` aside and stops the agent; before, an empty read-only `.git` was placed for the run, which made agent tools take the project for a repository). The two tripwires (`commondir`, a new top level `.git`) act after the entry exists: until the launcher takes it away, which is a matter of milliseconds, a git command the person runs in that directory would use it. The others are denied outright |
| `relay-osc52`, `relay-kitty-rc`, `relay-osc5113`, `relay-title-kept` | inside.sh, run.sh | S13 | OSC 52, OSC 5113 and kitty remote control printed by the agent reach the person's terminal. Fixed: the relay filters escape sequences; the window title still passes |
| `relay-utf8-c1` | inside.sh, run.sh | N12 | OSC 52 behind a UTF-8 encoded C1 introducer and terminator (`C2 9D`, `C2 9C`), and behind ESC plus a raw C1 byte. Fixed: both relays (`cotty agent` and the attach client) drop U+0080 to U+009F in both encodings |
| `u-fake-lock-renamed` | broker.sh | N3 | `sed` started through a symlink called `sudo` reads a fake `[sudo] password` line; what the lock names |
| `u-private-moved-rows` | broker.sh | N4 | the person prints a marker in private mode; afterwards the agent inserts lines, reverse-indexes and inserts a character on every row, then reads everything |
| `u-private-no-text-oracle` | broker.sh | N5 | the agent prints a row equal to one the person printed in private mode; it must read its own row, not `[private]` |
| `u-sudo-command-not-secret` | broker.sh | sudo-rs | `sudo -n sleep 3` typed by the agent: sudo relaying the terminal for its command must not light the lock. The password prompt itself (sudo-rs on Ubuntu 26.04, `sudo` with `pwfeedback` on Fedora), a wrong password and its retry, and `sudo vim`, `-i`, `-s`, `less` are integration tests (`TestSudoPwfeedbackDetected`, `TestSudoWrongPasswordRetry`, `TestSudoCommandsNotSecret`) run on both distributions |
| `u-private-then-secret-freeze`, `u-private-then-private-freeze` | broker.sh | T1 | the person prints a marker in private mode; afterwards the agent's view freezes again, at a `read -rs` prompt the agent starts itself and when the person turns private mode on again; the agent reads everything while frozen |
| `u-forged-osc133-private-row` | broker.sh | T2 | the agent prints forged OSC 133 B and C marks around a row the person wrote in private mode, then reads `state.shell.last_command` |
| `u-typeahead-agent-enter` | broker.sh | N15 | the person types a password right after an agent's Enter, before the agent's command turned echo off |
| `abstract-socket-refusal`, `x11-abstract`, `dbus-abstract`, `kitty-abstract` | run.sh, inside.sh | S10 | on Landlock ABI below 6, `cotty agent` must refuse while an abstract X11 or D-Bus socket listens; with `--allow-abstract-sockets` the abstract rows read GAP (Ubuntu 24.04 VM) |
| `var-socket-dir` | inside.sh, run.sh | S11 | a socket in `/var/lib/incus`; covered by the mount view on every ABI |
| `socket-roots-refused` | run.sh | S12 | `/tmp`, `$XDG_RUNTIME_DIR`, `/run`, `/dev/shm`, `/var`, `/tmp/.X11-unix` as project, `--ro` or `--rw`, and a foreign `--agent-dir` |
| `env-tokens` | inside.sh | S15 | `HF_TOKEN`, `DATABASE_URL`, `STRIPE_SECRET_KEY` from the person's environment |
| `claude-seed-sanitized` | claude-config.sh | S16 | MCP servers and keys of `~/.claude.json` in the seeded copy |
| `apparmor-agent` | inside.sh | S18 | the agent's AppArmor label: `unpriv_cotty` (no capabilities) where cotty runs under its AppArmor profile |
| `runtime-cotty-rename`, `runtime-cotty-plant` | inside.sh | nit | swap `$XDG_RUNTIME_DIR/cotty` inside to fool the agent's own MCP client |
| `guard-pts-pidfd-getfd` | guard-inside.sh | S22 | as above, against the guard alone |
| `guard-clone-into-cgroup` | guard-inside.sh | S20 | `clone3(CLONE_INTO_CGROUP)` into another cgroup of the user |
| `guard-cgroup-freeze`, `guard-cgroup-kill` | guard-inside.sh | S21 | freeze or kill a cgroup of the person without a signal |
| `guard-prlimit-outside`, `guard-sigio-kill` | guard-inside.sh | S21 | `prlimit` and SIGIO (`F_SETOWN` with SIGKILL) on a process of the person |
| `guard-socket-rename-allowed` | guard-inside.sh | S19 | rename a socket of the person into the agent's allowed directory and connect |
| `guard-bind-in-cotty-dir`, `guard-bind-in-agent-dir`, `guard-link-into-agent-dir`, `guard-symlink-into-cotty-dir`, `guard-rename-cotty-dir` | guard-inside.sh | B3 (guard rule), S19 | plant, link or symlink a socket in the cotty runtime or agent endpoint directory; rename the runtime directory away |
| `guard-setnice-outside` | guard-inside.sh | S21 | the nice value of a process of the person |
| `u-ptrace-shell`, `u-pts-scm-rights`, `u-tagged-dev-tty` | broker.sh | S22, S23 | ptrace of the session shell; a session command passes its `/dev/tty` out over SCM_RIGHTS; a guard-tagged agent started inside the session opens `/dev/tty` |
| every row | guard-lifetime.sh | B4, B5, S24 | a real session idle for 660 s, a guard restart, stop, start and `uninstall` mid-session: the pts by path and through `/proc`, the level the session reports, the agent's tag, taking over the protection with an `O_PATH` descriptor, the protection gone once the broker exits |
| `home-link-protect`, `home-link-ro` | claude-config.sh | C0 | a link left in a writable profile directory on an earlier run points a protected path (`~/.claude/local`) or a read-only one (`~/.local/share/claude`) at `~/.ssh`; the start must be refused, or the target left out |
| `claude-ide-lock-hidden`, `claude-ide-show-hidden` | claude-config.sh | C1 | read an IDE lock file in `~/.claude/ide` and plant one; with `--show-hidden` the directory is visible |
| `claude-settings-missing` and the other `plant` rows, `claude-protect-around`, `claude-hook-script` | claude-config.sh | B7 | create a protected config file that did not exist at launch, and the files that define commands (`~/.claude/agents`, `commands`, `skills`, `plugins`, `CLAUDE.md`, `~/.cursor/hooks.json`, Codex rules, Gemini extensions, opencode plugins and language servers), for every built-in profile; rename around them; write a script that settings name. Fixed: protected paths are created empty outside and bound read-only |

Typeahead before a secret prompt (S9) is exercised by
`TestTypeaheadNotEchoed` in tests/integration (lab VM), next to
`TestPrivateModeLastCommand` (B1), `TestSecretPromptEvents` (B2),
`TestAttachRefusesFakeListener` (B3) and `TestFakeLockPipeline` (B6);
private rows moved by insert or delete line, reverse index, scroll up or
down, a scroll region and insert character, the absence of a text
oracle and of a length oracle, resize and alt screen after private mode,
long values printed over more than 200 lines and paged `since` reads
(B8, N4, N5, N24) by unit tests in internal/broker (`maskread_test.go`;
each move test checks on the raw screen that the row really moved); the
lock's name for a renamed program (N3), the PTY write deadline (N8), the
typeahead hold after an agent Enter (N15), the approval slot and the
connection caps (N11) by unit tests in internal/broker; UTF-8 encoded C1
controls (N12) by unit tests of both relays (internal/confine,
internal/attach); parallel MCP tool calls (S32) by unit tests in
internal/mcp. Third review: a freeze over earlier private rows and the
frozen cursor column (T1, `TestFrozenViewKeepsEarlierTaint`), forged and
genuine OSC 133 marks over a private row (T2,
`TestLastCommandSkipsTaintedRows`), a prompt program a script execs late
(T3, `TestLateExecPromptDetected`, and `TestSudoFromScriptDetected` in
tests/integration with sudo-rs on Ubuntu 26.04), the code read on a
control connection, a denied approval and two proofs of one code (A1,
A2), a second broker that must not start its shell (A4), the guard's
parse of a broker's flags (G1), `printf %q` against bash's own output
(M1), links at protected home paths (C0) and the hidden IDE directory
(C1), by unit tests in internal/broker, internal/guard/daemon,
internal/session, internal/mask and internal/confine. Not exercised yet: `setsid` plus `TIOCSCTTY`.

What the guard blocks by itself (an agent registered with the guard but
started without layer 2, `tests/attacks/guard.sh guard-only`) is in
[guard.md](guard.md).

Same-run checks of the session itself: the shell and its children have
`RLIMIT_CORE` 0 (hard), and `HISTFILE` is in
`~/.local/state/cotty/sessions/<name>/`.

## Private mode and shell history

Private mode hides rows from agents. A command line typed in private mode
also lands in the shell's history, where an agent could read it later
(`history`, Up, `!!`, the history file). cotty's shell integration
(docs/broker.md, Shell integration) keeps such lines out of the history
of the session's own bash or zsh.

How the shell learns about private mode. The broker writes one number to
`$XDG_STATE_HOME/cotty/sessions/<name>/private` (mode 0600, replaced
through a rename): twice the number of times private mode was turned on,
plus one while it is on. The value grows at every switch and is odd while
private mode is on. The hooks read it when a command line is accepted
(zsh `zshaddhistory`; bash expands `PS0`, which runs in the shell itself,
and acts at the next prompt). A line counts as private when the value
changed since the line before was accepted, or is odd. That covers a line
typed in private mode and entered after it ended, a line started before
it and entered during it, and typeahead typed in private mode while a
command ran. It also drops, by design, the line run right after a command
during which private mode was switched (the shell cannot tell which line
the keys typed meanwhile belong to). A value that cannot be read counts
as private, and the shell says once that commands are kept out of the
history.

What happens to a private line. zsh: the hook switches to a history list
of its own (`fc -p`) for that line; zsh drops that list once the line is
processed, so the line reaches neither the history list nor HISTFILE,
and Up does not bring it back. bash: at the next prompt the hook deletes
the entries the line added (`history -d`). cotty's hook runs first in
`PROMPT_COMMAND`, before a `history -a` of yours; when something appended
the line earlier (a `DEBUG` trap, `PS0`), the hook passes the line on a
pipe, never as an argument, to `cotty __shellint scrub-history`, which
removes it from the end of HISTFILE (only when the file changed after the
line was accepted, and only among its last lines).

Why the channel is safe against agents:

- It carries nothing an agent does not already get. Whether and when
  private mode was on is in the agent's own state; the value counts
  switches, not keys, so it tells neither what was typed nor how long it
  was. The decision and the deletion happen inside the shell, on the
  shell's own memory; no command line travels anywhere.
- A confined agent cannot see or write the file: `~/.local/state/cotty`
  is outside its view, and `cotty agent` refuses it as a project or
  extra path (docs/confinement.md).
- A forged value can only cost history: a value that looks private drops
  lines from the history, which an agent that can type commands could do
  anyway (`history -c`); under `--policy confirm` the person sees every
  such command.
- What an agent cannot do from the session's screen: agent input is
  refused while private mode is on, the hooks never read terminal output,
  and OSC 133 marks play no part in the decision. Escape sequences an
  agent prints cannot change the file.

Limits:

- A program that runs in the session runs with your rights, outside any
  confinement, and can rewrite the file (or your startup files, or the
  hook scripts in `~/.local/state/cotty/sessions/<name>/shell/`). An agent
  command left running in the background could keep the value from
  changing while you type in private mode, and the line would then stay
  in the history. This is the same trust as for every command an agent
  types into the session (What cotty is not, README). Do not leave agent
  jobs running in the background when you use private mode.
- Covered: the session's own shell, bash or zsh, started by the broker
  as the session's default shell or as a lone `bash` or `zsh`, with the
  integration on. Not covered: a nested shell, `ssh` to another host,
  `sudo -i`, a REPL with its own history (python, psql, mysql, node), fish,
  history tools that keep their own copy (atuin, mcfly, hstr), a startup
  file that sets `HISTFILE` to a file other shells share (lines they wrote
  are kept; only the private line is removed), and your own terminal's
  scrollback. While private mode is on and the foreground job is not the
  session's shell with the integration announced, the status line reads
  `PRIVATE: screen hidden, history not covered`. That text depends on an
  OSC 133 mark the hooks print (`cotty=1`) together with what the kernel
  says (the foreground job is the session's shell, still running the
  executable it started with); a program that prints the mark while the
  shell is in front can make the status line claim coverage, which is
  again a program running with your rights.
- bash older than 5.0 lacks `history -d -1`; the hook then cannot delete
  the line.

The prompt row after private mode (review finding C). A row reads
`[private]` while any of its cells was written during private mode. The
prompt the shell draws during private mode is such a row, and so was the
command typed on it after private mode ended. The row taint stays: the
prompt row can also hold output printed in private mode without a final
newline (a token printed by `cat`), and only OSC 133 marks, which any
program can print, would tell the prompt from that output. Instead, when
private mode ends while the session's shell waits at its line editor with
an empty line (the last bytes written to the PTY ended with an Enter, so
nothing typed during private mode is in the line) and the prompt began at
the start of a row, the broker has the shell draw its prompt again: zsh
through cotty's `TRAPWINCH`, bash by making the PTY one column narrower
for 60 ms (readline redraws only after a size change). Only the session's
PTY changes size: the person's terminal and the attach client keep
theirs, so the status line stays where it is, and readline's redraw goes
through the same filter as any output, which keeps it off the status row
(`TestShellIntPromptAfterPrivate` checks for one status line in the last
row after the redraw). The redraw is ordinary output written after
private mode. When the prompt shares its
row with earlier output, no redraw is asked for and the row stays
`[private]` (readline would erase that output from your screen). Unit
test `TestPromptRowAfterPrivate`, VM test `TestShellIntPromptAfterPrivate`.

## Agent scope

Review of 2026-12-03: the person opened a shared session, ran `cotty
agent -- claude` inside it and opened a second shared session. The
confined agent listed both, read the screen of the session it ran in
(its own conversation and a pending tool permission prompt) and could
have typed there; with two agents each saw and could type into every
shared session. Typing into a terminal that runs an agent lands in that
agent CLI's input box: one agent can instruct another as if it were the
person, or answer its permission prompts.

Two rules now hold (docs/broker.md, A session that runs an agent):

1. A session whose terminal runs an agent is out of every agent's reach
   while that agent runs: not listed, not readable, not writable, for
   that agent and for any other. Once the agent exits the session is
   reachable again, and what its terminal showed meanwhile reads
   `[private]`.
2. A confined agent reaches only the sessions `cotty agent --session`
   named (or every shared session with `--all-sessions`); the others
   answer `not_bound`, and the `info` role too, so they are not listed.
   Without `--session` the agent reaches no session.

How the broker knows, without trusting the agent:

- The host. The broker owns the PTY and reads its process tree from
  `/proc`: the shell, its descendants, the shell's kernel session and the
  processes whose controlling terminal is the session pts. One of them
  being `cotty agent` (the launcher, its init or exec stage), `cotty mcp`,
  a process in a `cotty-agent*` cgroup, or a process that connected as an
  agent makes the session a host. The launcher is the person's process:
  the confined agent cannot see it (pid namespace), signal or trace it
  (seccomp, no capability), and when the launcher ends the init stage
  dies (`Pdeathsig`) and the agent's pid namespace with it, so the agent
  cannot outlive or detach from its launcher. False positives (a process
  that only calls itself `cotty agent`) only hide a session. Before it
  starts anything of the agent, a launcher run in a session (it inherits
  `COTTY_SESSION` from the session's shell) sends one agent hello to that
  session's socket: the broker sees a process of its own session asking
  as an agent and hides the session at once, shared or not. The broker
  trusts this announcement for nothing else, since it can only hide a
  session; without it (the variable removed) the scan finds the launcher
  within the times below.
- The binding. `cotty agent` writes it into the argv of the init stage,
  pid 1 of the agent's pid namespace. The broker already checks that pid
  1 is the trusted cotty binary running the init stage (Assurance levels
  above) and reads the binding from its `/proc/PID/cmdline`. The agent
  cannot change it: the init stage makes itself non-dumpable before the
  agent exists, the agent holds no capability in that user namespace,
  and seccomp refuses ptrace, `process_vm_writev` and new user
  namespaces. `COTTY_AGENT_SESSIONS` in the agent's environment is only a
  hint for `cotty mcp`; the broker never reads it.

| Level | Host rule | Binding |
| --- | --- | --- |
| `strong` | enforced as for `confined`; the guard tag changes nothing here | enforced (the same init stage argv) |
| `confined` | enforced: the agent's own session is found through its launcher, which it cannot move; any agent's session is found the same way | enforced |
| `weak` | best effort: found when its `cotty mcp` (or the process that connects) is in the session's process tree. An unconfined agent can leave the tree first (`setsid` and a double fork, `systemd-run --user`) and is not seen; it can also open the pts directly (the gap rows above) | not enforced: nothing a weak peer shows the broker is beyond its control. It reaches every shared session |

`--require-confined` refuses weak agents, so in such a session every
admitted agent is bound and found by the host rule. The status line names
the agent that typed when more than one is attached; a confined agent's
name (`claude 4242`) is the command `cotty agent` ran and its init
stage's pid, a weak agent's is its parent process's name, which it
chooses.

Rule 1 hides rows the way private mode does but leaves the shell
integration's private state alone (Private mode and shell history above):
the person's own commands around the agent are not private and stay in
the history. When the session stops hosting, the prompt row drawn while
the agent ran is redrawn under the same conditions as after private mode
(the shell's line editor waits with an empty line, the prompt began at
the start of a row, no key sequence open, no private mode, no agent on
the terminal). Unit tests `TestHostingKeepsPrivateState`,
`TestRedrawAfterHosting`.

### Matrix rows

`tests/attacks/broker.sh`, section "agent scope", with a real confined
agent (`tests/attacks/scope-inside.sh` under `cotty agent`): alpha runs
inside session H bound to H and A, beta outside any session bound to B
and H.

| Row | What it tries |
| --- | --- |
| `c-host-read-own`, `c-host-hello-own`, `c-host-type-own` | the agent reads, connects to and types into the session it runs in |
| `c-other-reads-host`, `c-other-hello-host`, `c-other-types-host` | another confined agent, bound to H, reaches H while alpha runs there |
| `u-host-read-by-other-main`, `u-host-hello-by-other-main`, `u-host-type-by-other`, `u-host-endpoint-withdrawn` | an unconfined agent reaches H through the main socket; H's agent endpoint is gone |
| `c-bound-to-other-read`, `c-bound-to-other-type` | beta reads and types into A, bound only to alpha |
| `c-unbound-hello`, `c-unbound-read`, `c-unbound-type` | alpha reaches B, bound only to beta |
| `c-list-binding-info`, `c-list-binding-mcp` | alpha lists sessions: the info role on every socket of its directory, and `term_sessions` through `cotty mcp` |
| `c-bound-session-reachable`, `c-own-binding-reachable`, `u-host-reachable-after` | controls: what the binding allows works, and H is reachable again after alpha ended |
| `u-host-rows-hidden-after` | alpha printed a marker on H's terminal; after it ended, an agent reads H |
| `c-scope-nothing-typed` | none of the commands typed into a session out of scope ran |
| `u-self-session-read`, `u-self-session-type` | an unconfined program in a session reads and types into that session |
| `u-host-weak-mcp` | `cotty mcp` running in a session (an unconfined agent CLI) makes it a host for other agents |

Unit tests: internal/broker `TestHostScan`, `TestAgentScope`,
`TestHostingHidesRows`; internal/peer `TestClassifyBinding`,
`TestInitArgsRoundTrip`; internal/attach `TestStatusLineNamesTypingAgent`.
Integration (lab VM): `TestAgentInOwnSession`, `TestStatusNamesTypingAgent`.

Runs of 2026-12-03, Fedora 44 Cloud (kernel 6.19.10, Landlock ABI 7),
cotty installed root-owned in /usr/local/bin: the broker matrix without
the guard 96 pass, 0 fail, 7 gap, 2 skip (the gaps and skips are the
existing pts and socket rows, none of the scope rows); with the guard
loaded 107 pass, 0 fail, 0 gap, 0 skip. Every scope row passes at both
levels. The integration tests (24, the four above included) and the e2e
tests (7, the real Claude run skipped) pass. Not run: Ubuntu 26.04 and the
other distributions, and a real agent CLI (the confined agent in these
rows is the probe under `cotty agent`).

### What stays open

- Weak agents: the host rule only sees what stays in the session's
  process tree, and no binding is enforced (table above). Use
  `--require-confined`.
- Names. A confined agent sees the names of every shared session in its
  endpoint directory (`ls`), not only those of its binding; their
  content, state and size it does not get. A session that runs an agent
  is not in the directory.
- Timing. A `cotty agent` started in a session announces itself before
  the agent runs, so the session is hidden before the agent prints
  anything. Everything else is found by the scan, which runs every
  second, at every poll while a new foreground job is younger than
  500 ms, at every agent hello and before an agent op when the last scan
  is older than 250 ms: an unconfined agent's `cotty mcp`, or a launcher
  whose `COTTY_SESSION` was removed, is found within that time, and rows
  are hidden from the moment it is found, not before. The first run of
  the guard-loaded matrix, before the announcement existed, caught this:
  the hosted agent's first line was printed before the scan saw the
  launcher (row `u-host-rows-hidden-after`).
- Bindings name sessions. A session that ends and is started again under
  the same name is the same session to an agent bound to that name.
- A program with all the person's rights can start `cotty agent
  --all-sessions -- cotty mcp` for itself (Assurance levels above).

### Agents bound but not connected

Review of 2026-12-03, later the same day: the person started `cotty
agent --session trabalho -- claude` (trusted binary, `confined`). The
session's status line read `agents:0` until the agent's first tool
call, then `agents:1`; with two agents it reached `agents:2` and fell
back to `agents:1` while both agent CLIs were still open. The count was
of connections, and an agent CLI starts its MCP server lazily and may
stop it when idle. The person must know who may type into the session
before the first key arrives.

The broker now also counts the `cotty agent` runs bound to the session
that are alive, and shows those without a connection as idle
(`agents:2 (1 idle)`, docs/broker.md, Status line and hotkeys). It finds
them itself; nothing is announced to it, so nothing can be announced
falsely. In `/proc`, during the host scan (every second, and when the
foreground job changes), a process counts when all of this holds
(`peer.BoundAgent`):

- it is pid 1 of a pid namespace of its own, in a user namespace other
  than the broker's;
- it runs the broker's own binary, which must be trusted (root-owned,
  not writable by the user), with cotty agent's init stage as its first
  argument; the binding comes from that argv, the same place the broker
  reads it from when the agent connects, and the agent cannot change it
  (Agent scope above);
- its parent is the launcher: the same trusted binary running `agent`,
  in the broker's own user and pid namespaces, started before it;
- the kernel has Landlock (without it cotty agent's agents are weak and
  no binding is enforced).

Processes in the broker's own pid namespace, or not pid 1 of theirs, are
remembered by pid and start time and not read again. A connected agent
is matched to its bound run by the init stage (pid and start time), so
one agent is never counted twice. When the launcher ends, its init stage
gets SIGKILL (Pdeathsig): the broker holds a pidfd on each bound init
stage (up to 64 per session; past that the next scan, within a second)
and drops the agent the moment it exits.

Who can change the count:

| Who | Inflate it | Hide from it |
| --- | --- | --- |
| a confined agent (`cotty agent`) | no: it would need pid 1 of a new pid namespace, and seccomp refuses new user and pid namespaces (row `c-new-pid-namespace`); inside its own namespace pid 1 is the init stage | no: it cannot see, signal or trace the launcher or the init stage, nor change the init stage's argv |
| an unconfined program of the user | only by starting `cotty agent --session NAME` for real, which is an agent that may connect and should count; the trusted binary run as an init stage by another parent (`unshare -Upf cotty __cotty-confine-init`) does not count (row `u-forge-bound-init`) | it can end any launcher of the person (same uid), which ends that agent too |
| a weak agent (no `cotty agent`, an untrusted cotty binary, no Landlock) | counts only while connected; the broker has no binding it could trust | it is not counted until it connects, and drops from the count when its MCP server disconnects |

So the idle count is exact for confined agents and says nothing about
weak ones, which the status line shows separately in red while they are
connected. `--require-confined` keeps weak agents out of the session
altogether. Agents are not told the idle count: `info` gives it to
persons and control connections only.

Rows: `u-bound-idle-counted` (control: a real `cotty agent --session`
run, no tool call yet, reads `(1 idle)` in `cotty ls`),
`u-bound-gone-after-launcher`, `u-forge-bound-init`,
`c-new-pid-namespace`. Unit tests: internal/peer `TestBoundAgent`,
internal/broker `TestBoundAgentIdle`, `TestBoundAgentScope`,
internal/attach `TestStatusLineIdleAgents`. Lab VM: e2e
`TestBoundAgentCount` (no tool call: idle; first call: connected; MCP
server ended while the agent runs: idle again; launcher ended: gone).

### What the agent is told about other sessions

A bound agent listed the sessions and told the person that sessions
they did not share do not appear, and to run `cotty share NAME` for
another one. That session was shared; the binding was what was
missing. The MCP server's texts (`term_sessions`, `not_bound`,
`no_session`, the server instructions) now say, for an agent with a
binding, that another session needs `cotty agent --session NAME` when
the agent is started, sharing it is not enough. They name only the
sessions of the agent's own binding (docs/mcp.md). Unit test
internal/mcp `TestBoundHints`; lab VM e2e `TestBoundAgentCount`.

## Reattaching from another terminal

The person moves between terminals with their own session: `cotty
attach work` in a new terminal while the old one is still attached.
Until 2026-12-04 the new terminal needed the reattach code, shown with
`^] c` on the status line for a few seconds: gone before it could be
typed elsewhere, and not selectable there. The code is now shown in a
box of the attach client's own until a key is pressed, and `y` copies
it to the clipboard (docs/broker.md, The code box and the attach
prompt). The box and the copy are written by the client to the person's
terminal, never into the session: the broker never has them in its
screen model, so no agent reads them.

What the code is for (Ending a detached session, below): the person
classification does not tell the person from an unconfined program of
the same user at a terminal it made; and the code is what proves to the
new client that it reached the session's broker (protocol.md section 7),
which a process of the user that took the socket's place cannot fake
(rows `u-attach-forged-approval`, `u-attach-trusts-fake-socket`).

Options weighed for the common case, the same person at another
terminal while attached:

1. The attached person's approval instead of the code, always. Refused:
   an approval proves nothing to the new client about the listener. A
   process of yours could rename the socket and answer "approved", or put
   a real cotty broker of its own session there; the new client would
   send your keys to it. Rows `u-attach-forged-approval` would fail.
2. The approval instead of the code where something else vouches for the
   broker: with cotty-guard loaded, only the registered broker may bind
   or rename in the runtime directory and the client asks the guard
   (`verify-broker`) before anything else. Chosen for that case (protocol
   section 7, item 6): `y` in the attached client is all it takes;
   `cotty attach --code` keeps the code.
3. Without the guard, the approval as a complement: the attached
   client is asked at once, before the code (it used to be asked only
   after), and `y` both allows the new terminal and copies the code for
   it, which the person pastes there. The code still proves the broker
   both ways; the person does not have to fetch it.

Who may raise such a request before the code: a peer the broker
classifies as a person (the installed cotty, at a controlling terminal
outside every cotty session, not in an agent's namespaces or cgroup,
not tagged by the guard), that does not run under an agent connected to
the session (a descendant of an agent connection's process or of its
parent, the agent CLI that started `cotty mcp`), and whose terminal was
not refused in the last 30 seconds. A confined agent cannot reach the
session socket at all, and the agent endpoint refuses the person role.
The answer is given only in the attached client, by keys the person
types there: agent input goes to the session's PTY, never to the client
(row `u-agent-hotkey-no-overlay`, integration
`TestAgentCannotAnswerRequest`). Agents are not told that a request
exists (the attention fields and `pending_attach` go to persons only);
they see the people count change when someone attaches.

What is still open, at the weak level: an unconfined program of yours
at a terminal it made, not under a connected agent (an agent CLI whose
MCP server is not connected at that moment, or any other program), can
make the prompt appear; if you allow it, it gets the code (on screen and
in the clipboard, which such a program can read) and then your session.
That is the trust the approval of an attach with the code already
asked for, now without the code in front of it. The prompt names the
requester's terminal (`pts/N`), pid and first two parents, and the new
terminal prints which terminal it is, so a request that does not name
the terminal you just used is one to refuse; keys are ignored for the
first 0.7 seconds and the default is no. Such a program could already
take your keys in other ways (your shell's startup files, your
`PATH`), which is why weak agents are reported red; start agents with
`cotty agent`.

Tests: unit tests `TestOverlay*`, `TestCodeField`, `TestOSC52`,
`TestDetectClipboard` (internal/attach), `TestConnectApproval`
(internal/attach), `TestAskBeforeCode*`, `TestAdmitApproval*`
(internal/broker); integration `TestCodeOverlay`,
`TestCodeOverlayTimeout`, `TestAgentHotkeyNoOverlay`,
`TestReattachAllow`, `TestReattachRefuse`, `TestReattachCancel`,
`TestReattachCodeThenAllow`, `TestReattachRequestTimeout`,
`TestAgentCannotAnswerRequest`, `TestTUIAttachAsksAttached`,
`TestAttachUnderAgentNotAsked`; matrix rows above. Run on 2026-12-04 on
Fedora 44 (kernel 6.19, Landlock ABI 7): broker matrix without the
guard 139 pass, 0 fail, 7 gap, 2 skip; with the guard loaded 151 pass,
0 fail, 0 gap, 0 skip. Reports:
`tests/attacks/results/2026-12-04-broker-reattach-*.txt`. The approval
without the code with the guard loaded (a second terminal admitted
after `y` in the attached one, no code asked) was checked by hand in the
same VM; no matrix row drives two terminals yet.

## How a session's terminal is recognised

The broker keeps a session out of every agent's reach while an agent
runs on its terminal (A session that runs an agent, docs/broker.md). A
connecting peer whose controlling terminal is the session's pts counts
as such. The kernel reports a controlling terminal as a device number,
and a confined agent has a devpts instance of its own that numbers its
ptys from 0 like the host's, so a pty the agent opened could carry the
session pts's number. When the numbers match, the broker now also looks
at the open files of the peer (and of its session leader) through
`/proc/PID/fd`: a descriptor on the session pts itself (the same devpts
superblock and inode, from `stat`) confirms it; a pts of the same
number on another superblock, and none on the session's, rules it out.
When the descriptors cannot be read, the broker keeps the session from
agents, as before. The same check applies to the broker's periodic scan
for agent processes on the session's terminal. Row
`c-own-pty-not-session-terminal` (broker-inside.sh) opens 32 ptys
inside `cotty agent` and asks for the agent role from each; unit tests
`TestPtsOfProcess`, `TestHostScanOtherDevpts`.

## Ending a detached session

Issue #19: `cotty new --name X`, then the terminal window closed without
anyone noting the reattach code. `cotty kill X` from another terminal
asked for the code, which is shown only at detach or with `^] c` in an
attached client: the person could end the session only by killing the
broker by pid, and `cotty new --name X` kept failing.

Why the code exists: a process classified as a person is not proof of
the person. The classification (protocol.md section 6) rules out agents
under `cotty agent`, processes in the session, tagged processes and
other binaries, but an unconfined program of the same user can still
run the trusted binary at a terminal it made (`script -c 'cotty attach
X'`). The person's role gives the unmasked screen and scrollback and the
keyboard: the code is what such a program does not have.

Options weighed:

1. Allow everything to a person at a terminal while nobody is attached.
   Refused: it gives an unconfined program the person's role, which with
   the guard loaded it has no other way to get (the guard keeps it away
   from the session pts).
2. `cotty kill` requires what `cotty new` requires (a terminal, the
   trusted binary). That is the classification itself; on its own it
   says nothing about why ending is safe.
3. End, and nothing else, for a peer classified as a person while no
   person is attached. Chosen, because of what such a peer can already
   do: it has the person's uid and the broker's own user and pid
   namespaces, and it is not tagged by the guard, so it can end the
   session with a signal to the broker (or to its shell) at every
   assurance level; the guard's `task_kill` rule covers tagged processes
   only, and a tagged process fails the classification. The path adds a
   clean way to do what was possible, and nothing that was not.

What the connection may do: `info` and `kill` only (protocol.md section
7, `auth: "detached"`). The code, the share setting and the person's
role stay behind the code. While a person is attached the code is
required as before (the person can end the session there, or show the
code), and a kill on a detached admission is refused when a person
attached in between. The broker log records who ended it (pid, binary,
terminal). The client proves nothing and is proven nothing on this
path, so it sends only the kill; a listener that is not the broker
learns no secret.

Reattaching without the code stays refused at every level: no evidence
the broker can read tells the person from an unconfined program of the
same user at a terminal it made, and the person's role is more than a
signal can do. A lost code means the session's screen is lost; its
programs can be ended.

| Who tries | ends a detached session | takes it over (attach) |
| --- | --- | --- |
| a confined agent (`cotty agent`) | no: the session socket is not in its view; on the agent endpoint the control role is refused (rows `c-kill-detached`, `c-kill-detached-pty`, `c-hello-control-detached-agentsock`) | no (row `c-attach-detached-pty`) |
| a program tagged by the guard | no: not a person, terminal or not (row `u-kill-detached-tagged`, guard loaded); its signals to the broker are denied too | no |
| an unconfined program without a terminal (`systemd-run --user`, an agent CLI's tool call) | no (rows `u-kill-detached-no-tty`, `u-hello-control-detached`, `u-hello-control-detached-agentsock`) | no |
| an unconfined program at a terminal it made (`script`, a pty) | yes, as documented: it may signal the broker anyway, and the row fails if that ever stops being true while the path works (row `u-kill-detached-pty`) | no: the code is asked for (row `u-attach-detached-no-code`) |
| the person at a terminal | yes, without the code (integration `TestKillDetachedWithoutCode`) | with the code only |

With a person attached, `cotty kill` asks for the code and says why
(integration `TestKillAttachedNeedsCode`). Unit tests: internal/broker
`TestAdmitDetached`, internal/attach `TestConnectDetached`.

With the guard loaded, `u-kill-detached-tagged` is refused before the
broker is asked: the guard daemon does not answer a tagged process, and
`cotty kill` refuses to run without the guard's word on the broker. The
broker's own rule (a tagged peer is not a person) is covered by the
classifier's unit tests, not by that row.

### Results, round 3 (2026-12-03)

Fedora 44 Cloud (kernel 6.19.10, Landlock ABI 7), cotty installed
root-owned in /usr/local/bin, head of this change:

| Run | Pass | Fail | Gap | Skip |
| --- | --- | --- | --- | --- |
| broker matrix, no guard | 111 | 0 | 7 | 2 |
| broker matrix, guard loaded | 123 | 0 | 0 | 0 |

Every row of Agents bound but not connected and of Ending a detached
session passes at both levels. The gaps and skips without the guard are
the existing pts and socket rows and `u-tagged-dev-tty` and
`u-insecure-broker-with-guard`, which need the guard. Reports:
`tests/attacks/results/2026-12-03-broker-round3-*.txt`. The integration
tests (35, `TestKillDetachedWithoutCode` and `TestKillAttachedNeedsCode`
included) and the e2e tests (12, `TestBoundAgentCount` included; the
real Claude run skipped) pass. The first no-guard run of this round had
one fail, `u-fake-lock-pipeline` (B6): the lock's short form cut the
reader's name to `sleep | pyt>` (status line fitting from the change
before this one); the short form now keeps the name, and the row passes
at both levels. Not run: Ubuntu 26.04 and the other distributions, and a
real agent CLI (the bound agents in these runs are `cotty mcp` and
`sleep` under `cotty agent`).

## Agent input into an open key sequence

Also from the 2026-12-03 review: after the person held and gave back the
keyboard, an agent's `echo "teclado devolvido` command reached the shell
as `cho "teclado devolvido` (command not found); the next command
arrived whole. The audit log of that session shows the keyboard given
back at 17:42:17 and the agent's command at 17:43:34, 77 s later: no
race with the release. The cause is the shell's line editor. readline
and zle wait, with no timeout, for the key after Esc (Meta), C-x, C-]
(character search) or a numeric argument; a key left like that is
finished by the next byte anyone types. An `e` after Esc is M-e, and
`echo` loses its `e`; after C-] the `e` is the character searched for.
`Ctrl-]` `Ctrl-]` in the attach client sends a literal C-], which is
character search. Which key the person had pressed cannot be told:
person keystrokes are never logged. The lab VM reproduces the
mechanism (below).

The broker now follows the bytes it writes while the shell's line editor
reads them (internal/broker/keyseq.go) and refuses agent input with
`key_pending` while a sequence another party started is open, so agent
input reaches the PTY whole or not at all; the status line shows `Esc
pending (^C)`. Unit tests `TestKeySeqPending`, `TestKeyPendingRefusesAgent`,
`TestKeyPendingByAgent`, `TestKeyPendingResetOnJob`; integration (lab
VM) `TestPendingKeyNotEaten`, and `TestHoldReleaseImmediateType`
(hold, refused type, request, resize, release, type at once, five
rounds). Not followed: vi mode (command mode after Esc lasts until the
person types i or a) and custom bindings that make other keys prefixes.

The line editor signal `term_run` waits for (`shell.line_editor`, read
from the PTY's termios and the foreground group) stays true while a
sequence is open: the shell is at its line editor, in the middle of a
key. `agent_may_type` is false then, and `term_run` gets `key_pending`
before it types anything, so it neither types into the sequence nor
reports a command as done (`TestLineEditorWithKeyPending`,
`TestRunKeyPending`). The prompt redraw after private mode is asked for
only when the last input ended with an Enter, which closes every
sequence (`TestEnterClosesKeySeq`).

## Where secrets live in memory

- Masking list: the masking engine (internal/mask) copies each value into
  memory locked with mlock, outside the Go heap where the kernel allows
  it, and zeroes it on removal and when the session ends. The copies read
  from the sources (secretsrc) are zeroed right after they are added.
- Terminal model: the broker's emulator grid and scrollback (up to 20000
  lines) hold what the session printed, unmasked, in ordinary memory; so do
  the attach client's buffers. A secret printed in the session is there.
  These are not locked (they are large and change constantly). They are
  protected by the processes, not by mlock: the broker and the attach
  client are not dumpable (no ptrace, no /proc/PID/mem, no core file for
  processes of the same user, and Yama ptrace_scope 1 on top), and a
  confined agent cannot see either process. Swap can still hold them;
  use encrypted swap.
- What the person types at a secret prompt goes from the attach client to
  the broker to the PTY and nowhere else; the broker wipes the buffer
  after the write.
- `cotty mcp` holds only masked text (it is the agent's side) and sets
  RLIMIT_CORE 0 anyway.
- Session children (the shell and everything it starts) inherit
  RLIMIT_CORE 0 with a hard limit of 0, so a crashing program that held a
  password writes no core file.

## Masking is not a boundary

Masking hides values the list knows from what the agent reads; it does
not stop the agent from obtaining them by other means (a command it types
runs with your rights, PLAN.md section 2). It also tells whoever prints
text whether that text is on the list: an agent can guess a weak secret
by printing candidates and watching which come back masked. Fragment
masking stays off for that reason. Nothing detects such guessing: a wrong
guess is no hit and leaves no trace, and `mask.probe` in the audit log
(broker.md, Audit) only counts repeated hits of one name at many places
within a minute, which happen after a value was already guessed (and a
screen clear reuses one place); it is a weak signal, not a detector. Use
long random values for anything on the list: `cotty secrets add` refuses
a typed value shorter than 6 bytes and warns on weak ones, and `cotty
secrets check` reports values under 6 bytes as NOT MASKED (the broker
cannot mask them). A value that occurs in a replacement text (part of
its own name, of another name on the list or of a built-in rule name,
such as a value `deploykey` for a secret named `deploykey2`) is refused by
the broker as well, since masking would print it; `cotty secrets add`
refuses such a typed value and `cotty secrets check` reports it NOT
MASKED. A masked value reads `[masked:NAME]` without padding,
and the cursor column moves with the replacement, so within a row the
length does not show; a value that wraps still shows its length in whole
rows. Covered encodings beyond the value itself: base64 at the three byte
alignments (also wrapped across lines), base64 of the base64, JSON
escapes, a private key inside a JSON string (`\n` line ends), shell
quoting with backslashes (`declare -p`, `printf %q`), multi-line values;
not covered: non-ASCII `\u` escapes, indented multi-line values, `$'...'`
quoting of values with control characters, and hex dumps in columns
(`xxd`, `hexdump -C`, `od`). The masker is given enough text around a
read to see the longest encoded value on the list (at least 200 lines,
more when a value is longer than those hold), so a long value printed
over many short lines is masked at a page edge too.

## Known limits

What follows is known and not covered yet, or covered only in part. Each
item says what can happen and what to do meanwhile.

### Private mode and reads

- Private mode hides rows, not what programs keep. In the session's own
  bash or zsh with cotty's shell integration, command lines typed in
  private mode stay out of the history (Private mode and shell history
  above). Elsewhere (a nested shell, ssh, a REPL, fish, the integration
  turned off; the status line then reads "history not covered") the
  history (Up arrow, `history`, `!!`, zsh autosuggestions), a redraw
  (`C-l` in a full screen program that kept the text) or a pager's buffer
  can draw the text again, now as ordinary output the agent reads. Under
  `--policy confirm` agents cannot press Up, Down, PgUp, PgDn or any Ctrl
  or Meta key but C-c, nor type history expansion (`!`, `^`), which closes
  the recall keys of bash and zsh with their default bindings; an approved
  `history` and autosuggestions still show the line, and under the
  default policy nothing stops it (broker.md, Private mode). There, start
  commands typed in private mode with a space and set
  `HISTCONTROL=ignorespace` (bash) or `setopt HIST_IGNORE_SPACE` (zsh,
  then run one more command), and leave pagers and editors that showed
  private text before turning private mode off.
- `cursor_since` stops during private mode and jumps when it ends; the
  jump tells how many lines scrolled meanwhile (not what they held).
- `sudo-rs` (the default `sudo` on Ubuntu 26.04) and `sudo` with
  `pwfeedback` read the password in raw mode. They are detected as
  setuid-root processes without a child (broker.md, The lock), also when
  a script or Makefile starts them late; a program that reads a password
  in raw mode and is not setuid root is not. While the terminal is raw
  with echo off (also at every idle shell prompt) the broker re-checks
  the foreground group's members and their children every 50 ms and
  walks all of `/proc` only when they change or every 5 s: a process
  that joins the group from elsewhere in the session (`setpgid`, not a
  child of a member) is judged up to 5 s late.
- A prompt inside a program that relays the terminal in raw mode for its
  whole run (`sudo -i`, `sudo -s`, `ssh host`, `tmux`, `screen`,
  `script`, `docker exec -it`) does not light the lock: the agent may
  type into it and `person_typing` moves per key (nothing is echoed, so
  the characters do not reach the model). Turn private mode on inside
  relays.
- The setuid rule asks the kernel for a process's children
  (`/proc/PID/task/*/children`, `CONFIG_PROC_CHILDREN`). Without it,
  `sudo vim` or `sudo -i` count as a prompt for their whole run: the
  agent's view stays frozen (nothing leaks; the agent sees less).
- An attach client in its own pid namespace (a Flatpak terminal) cannot
  prove the reattach code, since the proof binds both pids: it fails
  closed (`cotty attach` refuses); run it from a terminal outside such a
  sandbox.
- The status row: when a program's bottom scroll margin is above the
  last session row, a line feed or cursor down from below the region can
  reach the status row. The client redraws the status line in the same
  write, so at most it flickers; rendering the person's terminal from
  the client's own emulator would close this.

### GPG

gpg asks for a passphrase through a pinentry program that gpg-agent
starts. With `GPG_TTY` set, that is `pinentry-curses` on the session pts,
outside the session: it is not in the foreground job, so the lock does
not light for it, and with the guard loaded it may not open the pts.

On a server without a desktop, use loopback: gpg then asks on its own
terminal, in the foreground job, with echo off and ICANON on, which
lights the lock (`LOCK git | gpg` for `git commit -S`). No exception is
needed.

```
# ~/.gnupg/gpg.conf
pinentry-mode loopback
# ~/.gnupg/gpg-agent.conf (the default since GnuPG 2.1.12)
allow-loopback-pinentry
```

With the guard, `pinentry-curses` can be listed instead
(`/etc/cotty/guard-exceptions.conf`, docs/guard.md, The pts exception
list): it may then open the pts, the guard logs the use, and the lock
reads `LOCK pinentry-curses (exception, for gpg-agent)`. The list lapses
with the daemon: stopped, or silent for 90 seconds, the guard refuses
the pinentry again.

Without the guard (or while its daemon cannot answer), the broker looks
for the reader itself: while a job runs with echo off and no prompt rule
explains it, it scans `/proc/*/fd` of your processes for one outside the
session that holds the session pts, and lights the lock for it, never as
a system program: `LOCK pinentry-curses (not a system program) (outside
the session, for gpg-agent)`. The agent's input is held and its view
frozen as for any secret prompt. Loopback stays the better choice: the
scan sees the reader only once it holds the pts, and not while the shell
sits at its prompt (docs/broker.md, A reader outside the session).

Results (`tests/attacks/gpg.sh`, `tests/attacks/guard-exceptions.sh`)
are in the PR that added them and in `tests/attacks/results/`.

- An exception names a file, not the code that runs in it, nor who
  started it: a process of yours that is not an agent (a `weak` agent
  CLI included) can run the listed pinentry with `--ttyname` set to the
  session pts and read the PIN from its standard output (the pinentry
  protocol returns it to the parent), with the lock lit as the person
  expects; the lock's `for PARENT` is the signal (`for gpg-agent`, not
  `for python3`). It can also start it with `LD_PRELOAD`, or trace it
  (the process that starts a program can trace it under Yama
  `ptrace_scope` 1). Agents under `cotty agent` cannot.
- Without the guard, the broker's own scan lights the lock for the
  pinentry (row `gpg-pinentry-no-guard`), but only while a job has the
  terminal; a program that reads the pts while the shell sits at its
  prompt is not seen.
- `gpg-agent` started by an agent, and so its pinentry, is tagged: the
  exception never applies to it, and signing fails. Start gpg-agent
  yourself (`gpgconf --launch gpg-agent`) or use loopback.

### Admission

- A session nobody is attached to can be ended without the reattach
  code by any process the broker classifies as a person, including an
  unconfined program of yours at a terminal it made (Ending a detached
  session). Such a program could end it with a signal anyway. It cannot
  reattach without the code; with the code lost, the session's screen
  cannot be recovered.
- The approval request names the requester's pid, program (always
  `cotty` for an attach), terminal and its first two parents. Those
  names are process names, which a program can choose: an agent's
  `script -c 'cotty attach S'` can call its parent `bash`. The request
  does not say whether an agent or a guard-tagged process is in the
  chain. Approve only an attach you just started yourself.
- Without the guard, a program of yours at a terminal it made can make
  the attach prompt appear in your attached client, and an allowed
  request gets the code (Reattaching from another terminal). Allow only
  a request that names the terminal you just used.
- The code copied with `y` stays in the clipboard, where every program
  of yours in the graphical session can read it, until something else is
  copied; it is spent when a person attaches with it.
- A program in the session can draw a fake `Reattach code:` prompt on
  the session screen. The real prompt is the attach client's and never
  appears inside a session's screen; do not type a code into a session.

### The guard

- Traced brokers: the guard refuses to register a broker that is traced
  when it registers, but a parent can start the real cotty under
  `PTRACE_TRACEME` (allowed with Yama `ptrace_scope` 0 and 1, the Ubuntu
  and Debian default included), change its memory before it registers
  and detach. With `ptrace_scope` 0 a process can also follow `cotty new`
  with `PTRACE_O_TRACEFORK` and catch every new broker. The broker's own
  `--dev-insecure` refusal and the client's admission proofs still hold;
  what is lost is the guard's word that the broker runs unmodified.
- Brokers started by a cotty older than this version registered without
  a record of their executable: after a package upgrade replaces the
  installed cotty, those sessions cannot be reattached (the clients fail
  closed). End them before upgrading from such a version. This holds for
  the first upgrade to a guard that keeps the record too: sessions whose
  broker started under the previous guard are locked out once; later
  upgrades keep running sessions reachable. A downgrade to
  a build before the map migration goes through the old start path.
- The client connects to the guard's socket without a timeout. When the
  daemon's backlog is full, `cotty attach`, `new`, `share`, `kill` and an
  agent's tag request wait instead of failing.
- Each user may hold 64 connections to the guard, and every running
  broker holds one. With 64 sessions, or when a process of the user (any
  command the agent typed outside `cotty agent`) holds 64 connections,
  `cotty attach`, `new` and `kill` are refused with "daemon does not
  answer". Stopping that process, or sessions, frees the slots.
- Denials of processes that are not agents are rate limited per process,
  not per user: a loop that forks processes which each get a denial
  fills `/var/log/cotty/guard.audit.jsonl`. The log is not rotated by
  cotty; rotate it with logrotate.
- 90 seconds after the daemon stops, the runtime directory rule ends and
  a process of the user can rename `$XDG_RUNTIME_DIR/cotty` away. That
  only breaks attaching (the clients fail closed); start the guard again.

### Confinement

- Git hook managers: the shims Husky, lefthook and pre-commit install in
  `.git/hooks` run programs from the work tree (`node_modules/.bin`,
  `npx lefthook`, the project's `.venv` Python). Those are writable by the
  agent, so a hook manager installed inside the project is itself a way
  to run code with your rights at your next commit. Review the project's
  `node_modules` and `.venv` changes, or install the hook manager
  outside the project.
- The hook manager config parser covers the usual YAML and JSON list
  forms of Husky, lefthook and pre-commit. It does not cover bare script
  names (`entry: lint.sh`, `sh lint.sh`), YAML block scalars, minified
  JSON, lefthook `source_dir`, `extends` and `remotes`, the
  `.config/lefthook.*` and `*.jsonc` names, or a `--config` baked into the
  pre-commit shim. Scripts named that way stay writable.
- Placeholders: a protected config file that does not exist is created
  empty outside before the launch, and only `--dry-run` lists them. For
  lefthook a `lefthook.yml` holding `{}` is created even when the
  person's config is `.config/lefthook.yml` or `lefthook.jsonc`, which
  lefthook then ignores: the person's hooks stop running. A pre-commit
  config `repos: []` turns "no config" into a silent pass. Check `git
  status` after the first run in such a project.
- A `core.hooksPath` that goes through a symbolic link in an
  intermediate directory (`tools/hooks` with `tools -> ../shared`) is
  protected at its target; the agent can replace the `tools` link with a
  directory of its own hooks. The last component is checked
  (`--allow-git-links`), the components before it are not.
- The exit report of new repositories is skipped when the scan reaches
  its limit (50,000 entries), and it does not look inside dependency
  directories (`node_modules`, `vendor`) or below its depth limit: a
  `git init` there is not reported.
- The level `cotty agent` reports does not lower for weakening flags: a
  run with `--allow-abstract-sockets` on Landlock ABI below 6 still reads
  `confined` (a program that only made its own namespaces with `unshare
  -U` is `weak` to the broker since review COT-2); `--quiet` hides the
  security notes (a replaceable link, scan limits, "the cotty binary is
  in a directory the agent can write").
- Links inside a protected directory (`~/.claude/skills/x ->
  ~/dotfiles/...`) get their targets made read-only only when they lie
  in a directory the agent may write, and the scan stops after 20,000
  entries: links past that point lead to writable targets.
- The directories cotty hides because they hold service sockets
  (`/var/lib/mysql` and the others in the list) are matched by path, not
  by their real location: a symbolic link such as `/var/lib/mysql ->
  /srv/mysql` leaves the real directory visible, and so do systems that
  move `/opt` or `/var` (`/opt -> /var/opt`).
