# cotty shell integration for zsh: OSC 133 marks (prompt, command start,
# command executed, exit code) and the private mode history filter.
# Loaded by cotty's .zshenv in interactive session shells; see
# docs/broker.md, Shell integration, and docs/security.md, Private mode
# and shell history.
if [[ -z ${__cotty_hooks-} && -n ${COTTY_STATE_DIR-} ]]; then
	typeset -g __cotty_hooks=1
	typeset -g __cotty_state=$COTTY_STATE_DIR/private
	typeset -g __cotty_v=-1 __cotty_vprev=-1 __cotty_ran=

	# __cotty_get sets __cotty_v to the private state the broker keeps in
	# $COTTY_STATE_DIR/private: an even number while private mode is off,
	# odd while it is on, growing at every switch. Anything else, or a
	# missing file, gives -1, which counts as private (fail closed).
	__cotty_get() {
		emulate -L zsh
		local v=
		{ IFS= builtin read -r v <$__cotty_state } 2>/dev/null
		if [[ $v != <-> || ${#v} -gt 15 ]]; then
			v=-1
		fi
		__cotty_v=$v
	}
	__cotty_get
	__cotty_vprev=$__cotty_v

	# zshaddhistory runs when a command line is accepted, before it is
	# saved. A line typed while private mode was on (the state differs
	# from the one read for the line before, or is odd) goes into a
	# history list of its own (fc -p): zsh pops that list once the line is
	# processed, so the line is in neither the history list nor HISTFILE,
	# and Up does not bring it back.
	__cotty_addhistory() {
		emulate -L zsh
		__cotty_get
		local v=$__cotty_v
		local prev=$__cotty_vprev
		__cotty_vprev=$v
		if (( v < 0 || v != prev || v % 2 == 1 )); then
			fc -p
			if (( v < 0 )) && [[ -z ${__cotty_warned-} ]]; then
				typeset -g __cotty_warned=1
				print -ru2 -- 'cotty: the private mode state is unreadable; commands are kept out of the history'
			fi
		fi
		return 0
	}

	__cotty_preexec() {
		__cotty_ran=1
		builtin print -n '\e]133;C\a'
	}

	__cotty_precmd() {
		local s=$?
		if [[ -n $__cotty_ran ]]; then
			builtin print -n "\\e]133;D;$s\\a"
		fi
		__cotty_ran=
		builtin print -n '\e]133;A;cotty=1\a'
		# Keep __cotty_ps1 last: prompt frameworks add their hooks later
		# and set PS1 in them.
		if [[ ${precmd_functions[-1]-} != __cotty_ps1 ]]; then
			precmd_functions=(${precmd_functions:#__cotty_ps1} __cotty_ps1)
		fi
		return $s
	}

	# __cotty_ps1 puts the command start mark at the end of PS1 again
	# when something rewrote PS1.
	__cotty_ps1() {
		local s=$?
		if [[ $PS1 != *$'%{\e]133;B\a%}' ]]; then
			PS1=$PS1$'%{\e]133;B\a%}'
		fi
		return $s
	}

	# The broker sends SIGWINCH when private mode ends at an empty prompt,
	# so the prompt drawn during private mode is drawn again (and can be
	# read again). zsh redraws on its own only when the size changed.
	if (( ! ${+functions[TRAPWINCH]} )); then
		TRAPWINCH() {
			zle && zle .reset-prompt 2>/dev/null
			return 0
		}
	fi

	typeset -ga precmd_functions preexec_functions zshaddhistory_functions
	precmd_functions=(__cotty_precmd ${precmd_functions:#__cotty_precmd})
	preexec_functions=(__cotty_preexec ${preexec_functions:#__cotty_preexec})
	zshaddhistory_functions=(__cotty_addhistory ${zshaddhistory_functions:#__cotty_addhistory})
fi
