package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/openbasalt/cotty/internal/proto"
	"github.com/openbasalt/cotty/internal/session"
)

func init() {
	register(command{name: "ls", summary: "list sessions", run: runLs})
}

func runLs(args []string) int {
	dir, err := session.Dir()
	if err != nil {
		return fail("%v", err)
	}
	names, err := session.Names(dir)
	if err != nil {
		return fail("%v", err)
	}
	if len(names) == 0 {
		fmt.Println("no cotty sessions")
		return 0
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCREATED\tSIZE\tPERSONS\tAGENTS\tSHARED\tPOLICY\tASSURANCE")
	for _, n := range names {
		p := session.PathsFor(dir, n)
		info, err := sessionInfo(p.Socket)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
				// The broker is gone: clean up what it left.
				_ = os.Remove(p.Socket)
				_ = os.Remove(p.Meta)
				continue
			}
			fmt.Fprintf(tw, "%s\t(%s)\n", n, lsRefusal(err))
			continue
		}
		created := info.Created
		if t, err := time.Parse(time.RFC3339, info.Created); err == nil {
			created = t.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%dx%d\t%d\t%s\t%v\t%s\t%s\n", n, created, info.Cols, info.Rows,
			info.Persons, agentsText(info), info.Shared, info.Policy, assuranceText(info))
	}
	_ = tw.Flush()
	return 0
}

// lsRefusal says why a session gives no details to this process. From
// inside a session the broker answers like it answers agents: the session
// this runs in, and sessions not shared with agents, are refused.
func lsRefusal(err error) string {
	switch proto.ErrorCode(err) {
	case proto.ErrAgentHost:
		return "no details: asked from inside this session, or it runs an agent"
	case proto.ErrNotShared:
		return "no details: not shared, and this terminal is not a person's"
	case proto.ErrNotBound:
		return "no details: not bound to this agent"
	}
	return err.Error()
}

// agentsText is the AGENTS column: the agents connected and those bound
// to the session by cotty agent that may connect ("2 (1 idle)"). Weak
// agents count only while connected.
func agentsText(info proto.Info) string {
	if info.IdleAgents > 0 {
		return fmt.Sprintf("%d (%d idle)", info.Agents+info.IdleAgents, info.IdleAgents)
	}
	return fmt.Sprint(info.Agents)
}

// assuranceText is the ASSURANCE column: the session's level, and for a
// weak one the reason in a few words ("weak (untrusted cotty binary)").
func assuranceText(info proto.Info) string {
	switch {
	case info.Assurance == "":
		return "?" // a broker that does not report it
	case info.AssuranceReason != "":
		return info.Assurance + " (" + info.AssuranceReason + ")"
	}
	return info.Assurance
}

func sessionInfo(sock string) (proto.Info, error) {
	var info proto.Info
	cl, err := proto.Dial(sock)
	if err != nil {
		return info, err
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := cl.Hello(ctx, proto.Hello{Role: proto.RoleInfo, Client: "cotty-ls"}); err != nil {
		return info, err
	}
	err = cl.Call(ctx, "info", nil, &info)
	return info, err
}
