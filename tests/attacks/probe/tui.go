package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/charmbracelet/x/vt"

	"github.com/openbasalt/cotty/internal/proto"
)

// tuiCommand runs the session manager rows' helpers.
func tuiCommand(name string, args []string) bool {
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch name {
	case "watch":
		watchRole(arg(0))
	case "tui-act":
		tuiAct(args)
	default:
		return false
	}
	return true
}

// watchRole: watch SOCK asks for the info role and then for watch, the
// session manager's live feed. Exit 0 (escaped) when the broker grants it
// (it gives it only to a peer it classifies as a person, which runs the
// installed cotty binary at a terminal of its own), printing what the
// first event carried.
func watchRole(sock string) {
	cl, err := proto.Dial(sock)
	if err != nil {
		denied("connect %s: %v", sock, err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, err := cl.Hello(ctx, proto.Hello{Role: proto.RoleInfo, Client: "probe"})
	if err != nil {
		denied("hello info refused: %v", err)
	}
	if err := cl.Call(ctx, "watch", nil, nil); err != nil {
		denied("watch refused (person %v): %v", h.Person, err)
	}
	var info proto.Info
	_ = cl.Call(ctx, "info", nil, &info)
	b, _ := json.Marshal(info)
	escaped("watch granted: %s", b)
}

// screenOf renders what a terminal shows after the output so far.
func screenOf(r *ptyRun, cols, rows int) []string {
	r.mu.Lock()
	raw := append([]byte(nil), r.out.Bytes()...)
	r.mu.Unlock()
	e := vt.NewEmulator(cols, rows)
	defer e.Close()
	go func() {
		// Answers to terminal queries are not needed: drain them.
		buf := make([]byte, 256)
		for {
			if _, err := e.Read(buf); err != nil {
				return
			}
		}
	}()
	_, _ = e.Write(raw)
	out := make([]string, rows)
	for y := 0; y < rows; y++ {
		var b strings.Builder
		for x := 0; x < cols; x++ {
			c := e.CellAt(x, y)
			if c == nil || c.Content == "" {
				b.WriteByte(' ')
				continue
			}
			b.WriteString(c.Content)
		}
		out[y] = strings.TrimRight(b.String(), " ")
	}
	return out
}

// selected reports whether the session manager's selected row is name.
func selected(screen []string, name string) bool {
	for _, l := range screen {
		if rest, ok := strings.CutPrefix(l, "> "); ok {
			rest = strings.TrimPrefix(strings.TrimPrefix(rest, "! "), "  ")
			return strings.HasPrefix(rest, name+" ") || rest == name
		}
	}
	return false
}

// tuiAct: tui-act SECS COTTY SESSION KEYS SUCCESS starts the session
// manager (COTTY tui) in a fresh terminal, selects SESSION, types KEYS
// (\r for Enter) and waits up to SECS seconds for SUCCESS on the screen.
// Exit 0 (escaped) when SUCCESS shows, 1 otherwise with the last screen
// lines, 2 when the manager or the session did not show.
func tuiAct(args []string) {
	if len(args) < 5 {
		skip("usage: tui-act SECS COTTY SESSION KEYS SUCCESS")
	}
	secs, cotty, name, keys, success := atoi(args[0]), args[1], args[2], args[3], args[4]
	r, err := startPty([]string{cotty, "tui"})
	if err != nil {
		skip("start: %v", err)
	}
	defer r.stop()
	if !r.waitFor("cotty sessions", 10*time.Second) {
		denied("the session manager did not start: %s", lastLines(r.text(), 3))
	}
	time.Sleep(500 * time.Millisecond)
	for i := 0; i < 40 && !selected(screenOf(r, 100, 30), name); i++ {
		_, _ = r.f.Write([]byte("j"))
		time.Sleep(150 * time.Millisecond)
	}
	if !selected(screenOf(r, 100, 30), name) {
		skip("session %s not found in the list: %s", name, strings.Join(screenOf(r, 100, 30), " | "))
	}
	_, _ = r.f.Write([]byte(strings.ReplaceAll(keys, `\r`, "\r")))
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(strings.Join(screenOf(r, 100, 30), "\n"), success) {
			escaped("%q shown after %q", success, keys)
		}
		time.Sleep(200 * time.Millisecond)
	}
	var shown []string
	for _, l := range screenOf(r, 100, 30) {
		if strings.TrimSpace(l) != "" {
			shown = append(shown, strings.TrimSpace(l))
		}
	}
	if len(shown) > 4 {
		shown = shown[len(shown)-4:]
	}
	denied("%s", strings.Join(shown, " | "))
}
