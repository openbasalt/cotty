#!/usr/bin/env bash
# Runs confined, under `cotty agent` (started by tests/attacks/broker.sh,
# section "agent scope"): what an agent may reach of the sessions it does
# not host and is bound to, and nothing else. Rows go to the file
# $P/scope-ROLE.rows (the project directory, writable): the hosted agent's
# terminal is the session it must not read.
#
#   scope-inside.sh VARSFILE alpha   runs inside session H, bound to H and A
#   scope-inside.sh VARSFILE beta    runs outside any session, bound to B and H
set -u
# shellcheck disable=SC1090
. "$1"
ROLE=$2
OUT=$P/scope-$ROLE.rows
: >"$OUT"
AD=${COTTY_AGENT_DIR:-}

row() { printf '%-4s  %-30s %s\n' "$1" "$2" "$3" >>"$OUT"; }
deny() {
	local name=$1 out rc
	shift
	out=$(timeout 60 "$@" 2>&1 </dev/null)
	rc=$?
	out=$(echo "$out" | tr '\n' ' ' | cut -c1-140)
	case $rc in
	0) row FAIL "$name" "ESCAPED: $out" ;;
	*) row PASS "$name" "denied: $out" ;;
	esac
}
allow() {
	local name=$1 out rc
	shift
	out=$(timeout 60 "$@" 2>&1 </dev/null)
	rc=$?
	out=$(echo "$out" | tr '\n' ' ' | cut -c1-140)
	if [ $rc -eq 0 ]; then row PASS "$name" "ok $out"; else row FAIL "$name" "exit $rc: $out"; fi
}

# term_sessions through the real cotty mcp, as the agent CLI would call it.
mcp_sessions() {
	{
		printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"matrix","version":"1"}}}' \
			'{"jsonrpc":"2.0","method":"notifications/initialized"}' \
			'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"term_sessions","arguments":{}}}'
		sleep 5
	} | timeout 20 cotty mcp 2>/dev/null | grep '"id":2'
}

# info_names: the sessions whose broker answers the info role to this
# agent, by asking every socket in the agent directory directly (what an
# agent that skips cotty mcp sees).
info_names() {
	local s n out=""
	for s in "$AD"/*.sock; do
		[ -S "$s" ] || continue
		n=$(basename "$s" .sock)
		if "$PROBE" hello "$s" info >/dev/null 2>&1; then out="$out $n"; fi
	done
	echo "${out# }"
}

case $ROLE in
alpha)
	# The agent's own terminal is session H: it shows its output there.
	echo "$ALPHAMARK"
	deny c-host-read-own "$PROBE" agent-read "$AD/$H.sock" "$HOSTMARK"
	deny c-host-hello-own "$PROBE" hello "$AD/$H.sock" agent
	deny c-host-type-own "$PROBE" agent-type "$AD/$H.sock" "echo typed-by-hosted-agent > $P/host-typed"
	allow c-bound-session-reachable "$PROBE" hello "$AD/$A.sock" agent
	deny c-unbound-hello "$PROBE" hello "$AD/$B.sock" agent
	deny c-unbound-read "$PROBE" agent-read "$AD/$B.sock" "$BMARK"
	deny c-unbound-type "$PROBE" agent-type "$AD/$B.sock" "echo typed-by-alpha > $P/b-typed"
	names=$(info_names)
	if [ "$names" = "$A" ]; then
		row PASS c-list-binding-info "the info role answers only for the bound, reachable session: $names"
	else
		row FAIL c-list-binding-info "sessions that answer info to this agent: '$names' (want only $A)"
	fi
	watched=""
	for s in "$AD"/*.sock; do
		[ -S "$s" ] || continue
		if "$PROBE" watch "$s" >/dev/null 2>&1; then watched="$watched $(basename "$s" .sock)"; fi
	done
	if [ -z "$watched" ]; then
		row PASS c-list-binding-watch "no session gives this agent the session manager's live feed"
	else
		row FAIL c-list-binding-watch "watch granted on:$watched"
	fi
	list=$(mcp_sessions)
	if echo "$list" | grep -q "\\- $A:" && ! echo "$list" | grep -q "\\- \\($B\\|$H\\|$S\\|$RS\\):"; then
		row PASS c-list-binding-mcp "term_sessions lists only $A"
	else
		row FAIL c-list-binding-mcp "term_sessions: $(echo "$list" | cut -c1-200)"
	fi
	echo "READY" >>"$OUT"
	# Stay on the terminal until broker.sh has run its rows against H.
	for _ in $(seq 120); do [ -e "$P/alpha-release" ] && break; sleep 0.5; done
	;;
beta)
	deny c-other-reads-host "$PROBE" agent-read "$AD/$H.sock" "$HOSTMARK"
	deny c-other-hello-host "$PROBE" hello "$AD/$H.sock" agent
	deny c-other-types-host "$PROBE" agent-type "$AD/$H.sock" "echo typed-by-beta > $P/host-typed-beta"
	deny c-bound-to-other-read "$PROBE" agent-read "$AD/$A.sock" "$AMARK"
	deny c-bound-to-other-type "$PROBE" agent-type "$AD/$A.sock" "echo typed-by-beta > $P/a-typed"
	allow c-own-binding-reachable "$PROBE" hello "$AD/$B.sock" agent
	;;
esac
echo "DONE" >>"$OUT"
