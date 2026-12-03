# cotty shell integration for bash.
#
# The session broker starts bash in POSIX mode with ENV naming this file,
# the only startup file bash reads in that mode. It turns POSIX mode off,
# reads the startup files bash would have read itself, then installs the
# hooks: OSC 133 marks (prompt, command start, command executed, exit
# code) and the private mode history filter. See docs/broker.md, Shell
# integration, and docs/security.md, Private mode and shell history.
builtin set +o posix
if [ -z "${COTTY_BASH_POSIXLY_CORRECT+x}" ]; then
	builtin unset POSIXLY_CORRECT
fi
builtin unset COTTY_BASH_POSIXLY_CORRECT ENV
if [ -n "${COTTY_BASH_ENV+x}" ]; then
	builtin export ENV="$COTTY_BASH_ENV"
	builtin unset COTTY_BASH_ENV
fi
__cotty_bin=${COTTY_SHELLINT_BIN-}
builtin unset COTTY_SHELLINT_BIN

# The startup files, read here at the top level (not inside a function,
# where declarations would become local).
if builtin shopt -q login_shell; then
	if [ -r /etc/profile ]; then builtin . /etc/profile; fi
	if [ -r ~/.bash_profile ]; then
		builtin . ~/.bash_profile
	elif [ -r ~/.bash_login ]; then
		builtin . ~/.bash_login
	elif [ -r ~/.profile ]; then
		builtin . ~/.profile
	fi
else
	if [ -r /etc/bash.bashrc ]; then builtin . /etc/bash.bashrc; fi
	if [ -r ~/.bashrc ]; then builtin . ~/.bashrc; fi
fi

if [[ $- == *i* && -z ${__cotty_hooks-} && -n ${COTTY_STATE_DIR-} ]]; then
	__cotty_hooks=1
	__cotty_state=$COTTY_STATE_DIR/private

	# __cotty_get sets __cotty_v to the private state the broker keeps in
	# $COTTY_STATE_DIR/private: an even number while private mode is off,
	# odd while it is on, growing at every switch. Anything else, or a
	# missing file, gives -1, which counts as private (fail closed).
	__cotty_get() {
		__cotty_v=
		{ IFS= builtin read -r __cotty_v <"$__cotty_state"; } 2>/dev/null
		case $__cotty_v in '' | *[!0-9]*) __cotty_v=-1 ;; esac
		if ((${#__cotty_v} > 15)); then __cotty_v=-1; fi
	}
	# __cotty_read prints it (for PS0, see below).
	__cotty_read() {
		__cotty_get
		builtin printf '%s' "$__cotty_v"
	}

	# The value when the previous command line was accepted (or when the
	# hooks were installed), and the history position after the previous
	# prompt.
	__cotty_get
	__cotty_vprev=$__cotty_v
	__cotty_vpc=$__cotty_vprev
	__cotty_vpc2=$__cotty_vprev
	__cotty_hc=$HISTCMD
	__cotty_ran=
	__cotty_pre=-1
	__cotty_t=0
	# Set and empty: bash skips the arithmetic in ${var:0:N} of an unset
	# variable.
	__cotty_nil=
	__cotty_warned=

	# __cotty_private decides whether the command line that just ran was
	# typed while private mode was on: the state read when the line was
	# accepted (PS0) differs from the one read for the line before, or is
	# odd. Without the PS0 reading (promptvars off, PS0 replaced) it looks
	# at the last two prompts instead, which errs on the side of private.
	__cotty_private() {
		local v
		if [[ -n $__cotty_ran ]]; then
			v=$__cotty_pre
			if ((v < 0 || v != __cotty_vprev || v % 2 == 1)); then
				__cotty_vprev=$v
				return 0
			fi
			__cotty_vprev=$v
			return 1
		fi
		__cotty_get
		v=$__cotty_v
		if ((v < 0 || v != __cotty_vpc || __cotty_vpc != __cotty_vpc2 || v % 2 == 1)); then
			return 0
		fi
		return 1
	}

	# __cotty_drop removes the entries the last command line added to the
	# history list, and from HISTFILE when something (a history -a of
	# yours) already appended them.
	__cotty_drop() {
		local n=$((HISTCMD - __cotty_hc)) i text
		((n > 16)) && n=16
		for ((i = 0; i < n; i++)); do
			if [[ -n $HISTFILE && -f $HISTFILE && -n $__cotty_bin ]]; then
				# history prints "%5d" and two characters before the line.
				text=$(HISTTIMEFORMAT= builtin history 1)
				text=${text#"${text%%[![:space:]]*}"}
				text=${text#"${text%%[![:digit:]]*}"}
				text=${text:2}
				# The line goes to the helper on a pipe, never as an argument.
				builtin printf '%s' "$text" | "$__cotty_bin" __shellint scrub-history -since "$__cotty_t" -- "$HISTFILE" 2>/dev/null
			fi
			builtin history -d -1 2>/dev/null || break
		done
		if [[ $__cotty_pre == -1 && -z $__cotty_warned && -n $__cotty_ran ]]; then
			__cotty_warned=1
			builtin printf 'cotty: the private mode state is unreadable; commands are kept out of the history\n' >&2
		fi
	}

	__cotty_precmd() {
		local s=$?
		# Decide first: it also moves the baseline for the next line.
		if __cotty_private && ((HISTCMD > __cotty_hc)); then
			__cotty_drop
		fi
		if [[ -n $__cotty_ran ]]; then
			builtin printf '\e]133;D;%s\a' "$s"
		fi
		__cotty_vpc2=$__cotty_vpc
		__cotty_get
		__cotty_vpc=$__cotty_v
		__cotty_ran=
		__cotty_hc=$HISTCMD
		builtin printf '\e]133;A;cotty=1\a'
		return "$s"
	}

	# __cotty_ps1 runs last at every prompt: it puts the command start mark
	# at the end of PS1 again when a prompt framework rewrote PS1.
	__cotty_ps1() {
		local s=$?
		if [[ $PS1 != *'\[\e]133;B\a\]' ]]; then
			PS1=$PS1'\[\e]133;B\a\]'
		fi
		return "$s"
	}

	# PS0 is expanded when a command line has been read, before it runs.
	# The arithmetic in it runs in this shell (no subshell keeps the
	# result): it records the private state and the time, then prints the
	# command executed mark.
	PS0='${__cotty_nil:0:$((__cotty_pre=$(__cotty_read),__cotty_t=EPOCHSECONDS,__cotty_ran=1,0))}\e]133;C\a'"${PS0-}"

	if [[ "$(builtin declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
		PROMPT_COMMAND=(__cotty_precmd "${PROMPT_COMMAND[@]}" __cotty_ps1)
	else
		PROMPT_COMMAND=__cotty_precmd$'\n'"${PROMPT_COMMAND-}"$'\n'__cotty_ps1
	fi
fi
