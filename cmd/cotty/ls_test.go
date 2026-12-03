package main

import (
	"testing"

	"github.com/openbasalt/cotty/internal/proto"
)

func TestAgentsText(t *testing.T) {
	for _, tc := range []struct {
		agents, idle int
		want         string
	}{{0, 0, "0"}, {2, 0, "2"}, {0, 1, "1 (1 idle)"}, {1, 1, "2 (1 idle)"}} {
		if got := agentsText(proto.Info{Agents: tc.agents, IdleAgents: tc.idle}); got != tc.want {
			t.Errorf("%d connected, %d idle: %q, want %q", tc.agents, tc.idle, got, tc.want)
		}
	}
}
