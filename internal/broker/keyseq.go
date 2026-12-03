package broker

// keySeq follows the key sequences typed at the shell's line editor, to
// know when it is in the middle of one (review: the first character of
// an agent command was lost after the person used the keyboard).
//
// readline (bash) and zle (zsh) read some keys as the start of a longer
// sequence and wait, with no timeout, for the next key: Esc (a Meta
// prefix), C-x (a prefix keymap), C-] (character-search, which takes the
// next character as its argument), Esc C-] (the same backwards) and a
// numeric argument (Esc followed by digits or '-', which repeats the next
// key). A key left like that by one party is finished by the first byte
// the next party types: an agent's `echo hi` after the person's Esc runs
// as Meta-e followed by `cho hi`; after Esc 3 it becomes `eeecho hi`.
// The broker cannot see the line editor's state, but it sees every byte
// it writes to the PTY, so it follows the default bindings of both
// editors in emacs mode and refuses agent input (key_pending) while a
// sequence that someone else started is open. Agent input then reaches
// the PTY whole or not at all.
//
// Not followed: vi mode (after Esc the editor stays in command mode,
// where every letter is a command, until the person types i or a), and
// custom bindings that make other keys prefixes.

// keySeq states.
const (
	ksGround = iota
	ksEsc    // Esc: the next key is a Meta key
	ksArg    // Esc and digits or '-': a numeric argument for the next key
	ksCSI    // Esc [ and parameters: a cursor or function key, not finished
	ksSS3    // Esc O: one more byte finishes it
	ksCX     // C-x: the next key completes the C-x sequence
	ksSearch // C-] or Esc C-]: the next character is searched for
)

// maxCSI bounds the parameters of a key sequence followed as CSI; a
// longer one is no key a line editor knows.
const maxCSI = 32

type keySeq struct {
	st int
	n  int   // bytes in the current CSI
	by *conn // who typed the open sequence; nil is the person
}

// feed follows bytes written to the PTY while the shell's line editor
// reads them. by is the agent connection that typed them, nil for the
// person.
func (k *keySeq) feed(p []byte, by *conn) {
	for _, c := range p {
		k.step(c, by)
	}
}

func (k *keySeq) step(c byte, by *conn) {
	start := func(st int) {
		k.st, k.n, k.by = st, 0, by
	}
	switch k.st {
	case ksGround:
		switch c {
		case 0x1b:
			start(ksEsc)
		case 0x18:
			start(ksCX)
		case 0x1d:
			start(ksSearch)
		}
		return
	case ksEsc:
		switch {
		case c == '[':
			k.st, k.n = ksCSI, 0
		case c == 'O':
			k.st = ksSS3
		case c >= '0' && c <= '9' || c == '-':
			k.st = ksArg
		case c == 0x1d:
			k.st = ksSearch
		default:
			k.reset()
		}
	case ksArg:
		switch {
		case c >= '0' && c <= '9':
		case c == 0x1b:
			// Esc 1 Esc 2: the argument goes on.
		default:
			k.reset()
		}
	case ksCSI:
		k.n++
		if c >= 0x20 && c <= 0x3f && k.n < maxCSI {
			return
		}
		k.reset()
	default: // ksSS3, ksCX, ksSearch: one more byte finishes them
		// That byte belongs to the sequence (C-] Esc searches for Esc),
		// so it never starts another one.
		k.reset()
	}
}

// reset forgets any open sequence (the line editor stopped reading: a
// job took the terminal, or the sequence was finished).
func (k *keySeq) reset() { *k = keySeq{} }

// pending returns the name of the open sequence and who started it.
func (k *keySeq) pending() (string, *conn, bool) {
	switch k.st {
	case ksEsc:
		return "Esc", k.by, true
	case ksArg:
		return "Esc+digits", k.by, true
	case ksCSI, ksSS3:
		return "Esc sequence", k.by, true
	case ksCX:
		return "C-x", k.by, true
	case ksSearch:
		return "C-]", k.by, true
	}
	return "", nil, false
}
