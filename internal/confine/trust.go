package confine

// UntrustedBinaryNote is what cotty agent prints at start, and cotty
// doctor reports, when the running cotty binary would not be trusted by
// the brokers (peer.ExeTrust: not root-owned in a root-owned path). The
// agent still runs confined, but a broker believes only what its own,
// trusted binary reports: it treats the agent as weak and cannot enforce
// the agent's session binding, which it reads from that binary's init
// stage.
func UntrustedBinaryNote(why string) string {
	return "sessions do not trust this cotty binary (" + why + "): they report the agents it starts as weak and do not enforce their session binding (--session); install cotty root-owned, from a package or in /usr/local/bin"
}
