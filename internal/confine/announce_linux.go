package confine

import (
	"context"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
	"github.com/openbasalt/cotty/internal/session"
)

// announceHost tells the broker of the cotty session this launcher runs
// in (COTTY_SESSION, set by the broker for the session's shell) that its
// terminal now runs an agent, before anything of the agent starts: an
// agent hello from a process of the session makes the broker hide the
// session from every agent at once (docs/broker.md, A session that runs
// an agent), instead of at its next look at the session's processes.
// The broker does not trust the announcement for anything else: it can
// only hide a session. Without a session, or when the broker does not
// answer, nothing happens; the broker's own scan still finds the agent.
func announceHost(env []string) {
	name := GetEnv(env, "COTTY_SESSION")
	if name == "" || !session.ValidName(name) {
		return
	}
	dir, err := session.DirFor(GetEnv(env, "XDG_RUNTIME_DIR"))
	if err != nil {
		return
	}
	cl, err := proto.Dial(session.PathsFor(dir, name).Socket)
	if err != nil {
		return
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The answer (agent_host) is expected; it arrives once the broker
	// has hidden the session.
	_, _ = cl.Hello(ctx, proto.Hello{Role: proto.RoleAgent, Client: "cotty-agent-launcher"})
}
