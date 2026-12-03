package peer

import (
	"reflect"
	"testing"
)

func TestInitArgsRoundTrip(t *testing.T) {
	cases := []struct {
		sessions []string
		all      bool
		label    string
		want     Binding
		wantL    string
	}{
		{[]string{"work", "build"}, false, "claude", Binding{Known: true, Sessions: []string{"work", "build"}}, "claude"},
		{nil, false, "codex", Binding{Known: true}, "codex"},
		{[]string{"work"}, true, "", Binding{Known: true, All: true}, "agent"},
		// Names that are not session names are dropped, and so is text
		// that would smuggle another argument or a separator.
		{[]string{"a,b", "../x", "ok"}, false, "cl aude\x1b[31m", Binding{Known: true, Sessions: []string{"ok"}}, "claude31m"},
	}
	for _, c := range cases {
		argv := append([]string{"/proc/self/exe", InitStage}, InitArgs(c.sessions, c.all, c.label)...)
		b, l := ParseInitArgs(argv)
		if !reflect.DeepEqual(b, c.want) || l != c.wantL {
			t.Errorf("%v %v %q: got %+v %q, want %+v %q", c.sessions, c.all, c.label, b, l, c.want, c.wantL)
		}
	}
	// An init stage started without binding arguments binds nothing.
	if b, _ := ParseInitArgs([]string{"cotty", InitStage}); !b.Known || b.All || len(b.Sessions) != 0 {
		t.Errorf("no binding argument: %+v", b)
	}
}

func TestBindingAllows(t *testing.T) {
	b := Binding{Known: true, Sessions: []string{"work"}}
	if !b.Allows("work") || b.Allows("other") {
		t.Errorf("named binding: %+v", b)
	}
	if !(Binding{Known: true, All: true}).Allows("anything") {
		t.Error("--all-sessions must allow every session")
	}
	if (Binding{Known: false, All: true, Sessions: []string{"work"}}).Allows("work") {
		t.Error("an unknown binding allows nothing")
	}
}

// The binding a confined peer reports comes from its init stage's argv,
// which the agent cannot change; an unconfined peer has none.
func TestClassifyBinding(t *testing.T) {
	tasks := launchTree()
	tasks[1].argv = append([]string{"/proc/self/exe", InitStage}, InitArgs([]string{"work"}, false, "claude")...)
	useProc(t, tasks)
	c := classifier()
	c.SeccompFilter = true
	v := c.Classify(peerOf(tasks[3]))
	if v.Assurance != "confined" || !v.Agent.Binding.Allows("work") || v.Agent.Binding.Allows("other") {
		t.Fatalf("confined peer: %+v", v)
	}
	if v.Agent.Label != "claude 701" || v.Agent.InitPID != 701 || v.Agent.InitStart != 110 {
		t.Errorf("identity: %+v", v.Agent)
	}
	// The same peer without the confinement (no seccomp): weak, no binding,
	// labelled after its parent.
	tasks[3].secc = 0
	useProc(t, tasks)
	in := peerOf(tasks[3])
	in.Chain = []string{"702 claude", "701 cotty"}
	v = c.Classify(in)
	if v.Assurance != "weak" || v.Agent.Binding.Known || v.Agent.Binding.Allows("work") {
		t.Fatalf("weak peer: %+v", v)
	}
	if v.Agent.Label != "claude 702" {
		t.Errorf("weak label: %q", v.Agent.Label)
	}
}
