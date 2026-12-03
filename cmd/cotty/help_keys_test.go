package main

import (
	"strings"
	"testing"
)

// The keys section names every hotkey the attach client handles.
func TestSessionKeysHelp(t *testing.T) {
	for _, k := range []string{"Ctrl-]", "\n  k ", "\n  p ", "\n  y  n ", "\n  a  x ", "\n  s ", "\n  c ", "\n  d ", "\n  ? "} {
		if !strings.Contains(sessionKeysHelp, k) {
			t.Errorf("keys help lacks %q", k)
		}
	}
}
