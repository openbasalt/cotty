package broker

import "testing"

func TestKeySeqPending(t *testing.T) {
	agent := &conn{}
	cases := []struct {
		in      string
		pending bool
	}{
		{"echo hi", false},
		{"\x1b", true},                    // Esc alone: a Meta prefix
		{"\x1bb", false},                  // M-b, finished
		{"\x1b3", true},                   // numeric argument
		{"\x1b12", true},                  // still the argument
		{"\x1b12x", false},                // x repeated 12 times: finished
		{"\x1b-", true},                   // negative argument
		{"\x1b[", true},                   // half a cursor key
		{"\x1b[1;5", true},                // parameters, no final byte yet
		{"\x1b[A", false},                 // Up
		{"\x1b[1;5D", false},              // C-Left
		{"\x1bO", true},                   // half an SS3 key
		{"\x1bOH", false},                 // Home
		{"\x18", true},                    // C-x prefix
		{"\x18\x05", false},               // C-x C-e
		{"\x1d", true},                    // C-] character search
		{"\x1dk", false},                  // searched for k
		{"\x1b\x1d", true},                // M-C-] backwards search
		{"\x1d\x1b", false},               // C-] Esc searches for Esc: finished
		{"\x1b[200~text\x1b[201~", false}, // a bracketed paste
		{"abc\x1b", true},
		{"\x1b\x1b", false},
	}
	for _, c := range cases {
		var k keySeq
		k.feed([]byte(c.in), nil)
		_, by, ok := k.pending()
		if ok != c.pending {
			t.Errorf("%q: pending %v, want %v", c.in, ok, c.pending)
		}
		if ok && by != nil {
			t.Errorf("%q: started by an agent, want the person", c.in)
		}
	}
	// Across writes, and the party that started it is kept.
	var k keySeq
	k.feed([]byte("\x1b"), agent)
	if _, by, ok := k.pending(); !ok || by != agent {
		t.Fatal("agent's Esc not followed")
	}
	k.feed([]byte("["), nil)
	if _, by, ok := k.pending(); !ok || by != agent {
		t.Fatal("the sequence changed owner midway")
	}
	k.feed([]byte("B"), nil)
	if _, _, ok := k.pending(); ok {
		t.Fatal("finished sequence still pending")
	}
	// A very long CSI is no key: dropped.
	k.reset()
	long := "\x1b["
	for i := 0; i < 40; i++ {
		long += "1"
	}
	k.feed([]byte(long), nil)
	if _, _, ok := k.pending(); ok {
		t.Error("overlong CSI still pending")
	}
}
