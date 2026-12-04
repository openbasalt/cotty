package tui

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/openbasalt/cotty/internal/proto"
)

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func info(name string, mod func(*proto.Info)) *proto.Info {
	i := &proto.Info{Session: name, Created: now.Add(-2 * time.Hour).Format(time.RFC3339), Policy: "auto",
		Rows: 40, Cols: 158, Persons: 1, Assurance: proto.AssuranceConfined}
	if mod != nil {
		mod(i)
	}
	return i
}

// sample is a list with every kind of row.
func sample() []Session {
	return []Session{
		{Name: "work", Person: true, Info: info("work", func(i *proto.Info) { i.Shared = true; i.Agents = 1; i.IdleAgents = 1 })},
		{Name: "2", Person: true, Info: info("2", nil)},
		{Name: "build", Person: true, Info: info("build", func(i *proto.Info) {
			i.Shared, i.Agents, i.Assurance, i.AssuranceReason = true, 1, proto.AssuranceWeak, "agent not started with cotty agent"
			i.Attention = &proto.Attention{KeyboardRequest: true}
		})},
		{Name: "deploy", Person: true, Info: info("deploy", func(i *proto.Info) {
			i.Shared, i.Policy = true, "confirm"
			i.Attention = &proto.Attention{SecretPrompt: &proto.Program{Name: "sudo", Trust: proto.TrustSystem, AgentStarted: true}}
		})},
		{Name: "10", Person: true, Info: info("10", func(i *proto.Info) {
			i.Attention = &proto.Attention{Confirmation: true, AttachRequests: 1}
		})},
		{Name: "1", Person: true, Info: info("1", nil)},
		{Name: "other", Note: "not shared, and this terminal is not a person's"},
	}
}

func model(w, h int) *Model {
	m := &Model{Width: w, Height: h, Now: now, NoColor: true}
	m.SetRows(sample())
	return m
}

func names(rows []Session) string {
	var n []string
	for _, r := range rows {
		n = append(n, r.Name)
	}
	return strings.Join(n, " ")
}

// TestOrder: sessions that need the person first, the most urgent need
// first (a secret prompt, then an attach request, a held line, a keyboard
// request), then by name with numbers in numeric order.
func TestOrder(t *testing.T) {
	m := model(158, 30)
	if got, want := names(m.Rows), "deploy 10 build 1 2 other work"; got != want {
		t.Fatalf("order %q, want %q", got, want)
	}
	if m.AttentionCount() != 3 {
		t.Errorf("attention count %d", m.AttentionCount())
	}
}

func TestNeeds(t *testing.T) {
	m := model(158, 30)
	byName := map[string][]Need{}
	for _, r := range m.Rows {
		byName[r.Name] = Needs(r)
	}
	if n := byName["deploy"]; len(n) != 1 || n[0].Short != "LOCK sudo" || !strings.Contains(n[0].Long, "green lock") ||
		!strings.Contains(n[0].Long, "started by an agent") {
		t.Errorf("deploy: %+v", n)
	}
	if n := byName["10"]; len(n) != 2 || n[0].Short != "attach request" || n[1].Short != "confirm line" {
		t.Errorf("10: %+v", n)
	}
	if n := byName["work"]; n != nil {
		t.Errorf("work: %+v", n)
	}
	amber := Needs(Session{Info: info("x", func(i *proto.Info) {
		i.Attention = &proto.Attention{SecretPrompt: &proto.Program{Name: "python3", Trust: proto.TrustOther}}
	})})
	if len(amber) != 1 || !strings.Contains(amber[0].Long, "amber lock") || strings.Contains(amber[0].Long, "agent") {
		t.Errorf("amber: %+v", amber)
	}
}

// checkScreen: exactly Height lines, none wider than Width, the rendered
// form too.
func checkScreen(t *testing.T, m *Model) []string {
	t.Helper()
	plain := m.Plain()
	if len(plain) != m.Height {
		t.Fatalf("%d lines, want %d", len(plain), m.Height)
	}
	for i, l := range plain {
		if w := ansi.StringWidth(l); w > m.Width {
			t.Errorf("line %d is %d wide (max %d): %q", i, w, m.Width, l)
		}
	}
	for i, l := range m.Render() {
		if w := ansi.StringWidth(l); w > m.Width {
			t.Errorf("rendered line %d is %d wide (max %d)", i, w, m.Width)
		}
	}
	if os.Getenv("TUI_DUMP") != "" {
		t.Logf("%dx%d:\n%s", m.Width, m.Height, strings.Join(plain, "|\n")+"|")
	}
	return plain
}

func TestLayouts(t *testing.T) {
	for _, tc := range []struct {
		w, h    int
		perRow  int
		want    []string
		notWant []string
	}{
		{158, 30, 1, []string{"NAME", "ASSURANCE", "weak (agent not started with cotty agent)", "LOCK sudo", "1+1i"}, nil},
		{69, 24, 1, []string{"NAME", "ASSUR", "LOCK sudo", "wants keyboard"}, nil},
		{40, 24, 2, []string{"! LOCK sudo", "! wants keyboard"}, []string{"ASSUR"}},
	} {
		m := model(tc.w, tc.h)
		plain := checkScreen(t, m)
		text := strings.Join(plain, "\n")
		for _, s := range tc.want {
			if !strings.Contains(text, s) {
				t.Errorf("%d columns: %q missing:\n%s", tc.w, s, text)
			}
		}
		for _, s := range tc.notWant {
			if strings.Contains(text, s) {
				t.Errorf("%d columns: %q present:\n%s", tc.w, s, text)
			}
		}
		// The first session (deploy) is selected and marked.
		found := false
		for _, l := range plain {
			if strings.HasPrefix(l, "> ! deploy") {
				found = true
			}
		}
		if !found {
			t.Errorf("%d columns: no selected, marked deploy row:\n%s", tc.w, text)
		}
		// Every action has a plain letter on screen.
		for _, k := range []string{"a attach", "n new", "e end", "s share", "c code", "g agent cmd", "q quit"} {
			if !strings.Contains(text, k) {
				t.Errorf("%d columns: key %q not shown", tc.w, k)
			}
		}
	}
}

// TestSmallAndResize: tiny and changing sizes never overflow, and the
// selection stays visible.
func TestSmallAndResize(t *testing.T) {
	m := model(40, 24)
	for i := 0; i < 6; i++ {
		m.Key(Key{Rune: 'j'})
	}
	for _, sz := range [][2]int{{40, 8}, {69, 10}, {20, 5}, {158, 40}, {10, 3}, {40, 24}} {
		m.Width, m.Height = sz[0], sz[1]
		plain := checkScreen(t, m)
		if sz[1] >= 8 && !strings.Contains(strings.Join(plain, "\n"), "> ") {
			t.Errorf("%dx%d: the selection is not visible:\n%s", sz[0], sz[1], strings.Join(plain, "\n"))
		}
	}
}

// TestSessionEnds: the selected session ends while listed; the selection
// moves to the row that took its place, and a new session appears
// without moving it.
func TestSessionEnds(t *testing.T) {
	m := model(69, 24)
	m.Select("build")
	rows := sample()
	var left []Session
	for _, r := range rows {
		if r.Name != "build" {
			left = append(left, r)
		}
	}
	m.SetRows(left)
	if s, _ := m.Current(); s.Name != "1" {
		t.Errorf("after build ended the selection is %q, want 1 (the next row)", s.Name)
	}
	m.SetRows(append(left, Session{Name: "0", Person: true, Info: info("0", nil)}))
	if s, _ := m.Current(); s.Name != "1" {
		t.Errorf("a new session moved the selection to %q", s.Name)
	}
	m.SetRows(nil)
	checkScreen(t, m)
	if _, ok := m.Current(); ok {
		t.Error("a selection in an empty list")
	}
	if a := m.Key(Key{Name: "enter"}); a.Kind != ActNone {
		t.Errorf("enter on an empty list: %+v", a)
	}
}

func TestKeysList(t *testing.T) {
	m := model(69, 24)
	if a := m.Key(Key{Rune: 'a'}); a.Kind != ActAttach || a.Name != "deploy" {
		t.Errorf("a: %+v", a)
	}
	m.Key(Key{Rune: '3'})
	if s, _ := m.Current(); s.Name != "build" {
		t.Errorf("3 selected %q", s.Name)
	}
	if a := m.Key(Key{Rune: 's'}); a.Kind != ActShare || a.On || a.Name != "build" {
		t.Errorf("s on a shared session: %+v", a)
	}
	if a := m.Key(Key{Rune: 'g'}); a.Kind != ActAgentCmd || a.Text != "cotty agent --session build -- " {
		t.Errorf("g: %+v", a)
	}
	// End asks first.
	if a := m.Key(Key{Rune: 'e'}); a.Kind != ActNone || m.Mode != ModeConfirm {
		t.Fatalf("e: %+v mode %v", a, m.Mode)
	}
	if a := m.Key(Key{Rune: 'n'}); a.Kind != ActNone || m.Mode != ModeList {
		t.Errorf("n at the question: %+v", a)
	}
	m.Key(Key{Rune: 'e'})
	if a := m.Key(Key{Rune: 'y'}); a.Kind != ActEnd || a.Name != "build" {
		t.Errorf("y at the question: %+v", a)
	}
	// The code: where to find it (the manager never holds one).
	m.Key(Key{Rune: 'c'})
	if !strings.Contains(m.Message, "shown when you detach") {
		t.Errorf("c: %q", m.Message)
	}
	// A session that gave no details (no person view): no person action.
	m.Select("other")
	if a := m.Key(Key{Rune: 'a'}); a.Kind != ActNone {
		t.Errorf("attach to a session that did not classify us as a person: %+v", a)
	}
	if a := m.Key(Key{Rune: 'q'}); a.Kind != ActQuit {
		t.Errorf("q: %+v", a)
	}
	m.Key(Key{Rune: '?'})
	if m.Mode != ModeHelp {
		t.Error("? did not open the help")
	}
	checkScreen(t, m)
	m.Key(Key{Rune: 'x'})
	if m.Mode != ModeList {
		t.Error("a key did not close the help")
	}
}

func TestNewForm(t *testing.T) {
	m := model(40, 20)
	m.Key(Key{Rune: 'n'})
	for _, r := range "work" {
		m.Key(Key{Rune: r})
	}
	m.Key(Key{Name: "enter"})
	if m.Mode != ModeNewName || !strings.Contains(m.Message, "exists") {
		t.Fatalf("an existing name was accepted: mode %v %q", m.Mode, m.Message)
	}
	for range "work" {
		m.Key(Key{Name: "backspace"})
	}
	for _, r := range "ops.1" {
		m.Key(Key{Rune: r})
	}
	m.Key(Key{Name: "enter"})
	if m.Mode != ModeNewOpts {
		t.Fatalf("mode %v after the name", m.Mode)
	}
	checkScreen(t, m)
	m.Key(Key{Rune: 'a'})
	m.Key(Key{Rune: 'p'})
	m.Key(Key{Rune: 'r'})
	a := m.Key(Key{Rune: 'y'})
	want := NewOptions{Name: "ops.1", Shared: true, Confirm: true, RequireConfined: true}
	if a.Kind != ActNew || a.New != want {
		t.Errorf("new: %+v, want %+v", a, want)
	}
	// Backspace on an empty name leaves the form (phones send no Esc).
	m.Key(Key{Rune: 'n'})
	m.Key(Key{Name: "backspace"})
	if m.Mode != ModeList {
		t.Errorf("backspace on an empty name: mode %v", m.Mode)
	}
	m.Key(Key{Rune: 'n'})
	for _, r := range "-bad" {
		m.Key(Key{Rune: r})
	}
	m.Key(Key{Name: "enter"})
	if m.Mode != ModeNewName || !strings.Contains(m.Message, "invalid name") {
		t.Errorf("an invalid name: mode %v %q", m.Mode, m.Message)
	}
}

// TestLimited: a process that is not a person for the brokers gets no
// person action, and the screen says why.
func TestLimited(t *testing.T) {
	m := model(69, 20)
	m.Limited, m.LimitedWhy = true, "this terminal is a cotty session's"
	text := strings.Join(checkScreen(t, m), "\n")
	if !strings.Contains(text, "read only") || strings.Contains(text, "a attach") || strings.Contains(text, "n new") {
		t.Errorf("limited screen:\n%s", text)
	}
	for _, r := range "anes" {
		if a := m.Key(Key{Rune: r}); a.Kind != ActNone {
			t.Errorf("%c in limited mode: %+v", r, a)
		}
		m.Mode = ModeList
	}
	if a := m.Key(Key{Rune: 'g'}); a.Kind != ActAgentCmd {
		t.Errorf("g in limited mode: %+v", a)
	}
}

func TestDecode(t *testing.T) {
	keys := Decode([]byte("j\x1b[Bk\x1bOA\r\x7f\x03\x1b\x1b[1;5Cé?\x1b["))
	var got []string
	for _, k := range keys {
		if k.Name != "" {
			got = append(got, k.Name)
		} else {
			got = append(got, string(k.Rune))
		}
	}
	if s := strings.Join(got, ","); s != "j,down,k,up,enter,backspace,ctrl-c,esc,right,é,?" {
		t.Errorf("decoded %s", s)
	}
}

// TestCleanNames: text from a broker cannot carry terminal controls.
func TestCleanNames(t *testing.T) {
	m := model(69, 20)
	rows := sample()
	rows[3].Info.Attention.SecretPrompt.Name = "x\x1b]52;c;AAAA\x07"
	m.SetRows(rows)
	for _, l := range m.Render() {
		if strings.Contains(l, "\x1b]52") || strings.Contains(l, "\x07") {
			t.Fatalf("a control sequence from a program name reached the screen: %q", l)
		}
	}
}
