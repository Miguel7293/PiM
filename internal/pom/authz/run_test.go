package authz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

var (
	runA = strings.Repeat("a", 32)
	runB = strings.Repeat("b", 32)
)

func (e *env) events() string {
	e.t.Helper()
	log, err := e.Log(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	var all []string
	for _, entry := range log.Entries {
		all = append(all, entry.Event)
	}
	return strings.Join(all, " ")
}

func TestRunIsLogged(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.enable()
	e.authorize(grant())
	g, err := e.Start(ctx, "eva", check(), runA, "example")
	if err != nil || g.AuthorizedBy != "ana" {
		t.Fatalf("grant = %+v, %v", g, err)
	}
	if p, ok, err := e.RunProject(ctx, runA); p != project || !ok || err != nil {
		t.Errorf("project = %q, %v, %v", p, ok, err)
	}
	if _, ok, err := e.RunProject(ctx, runB); ok || err != nil {
		t.Errorf("unknown run: %v, %v", ok, err)
	}
	_, err = e.Start(ctx, "eva", check(), runA, "example")
	wantReason(t, err, InvalidRun)
	wantReason(t, e.Stopped(ctx, "eva", other, runA), InvalidRun)

	// What has happened is written down even if the clock went back.
	e.clock.set(start.Add(-time.Hour))
	v := findings.Validation{Result: findings.Inconclusive, Reason: "time_limit", Check: "example", ImageDigest: image}
	wantReason(t, e.Finished(ctx, "eva", other, usedFn, runA, v), InvalidRun)
	if err := e.Finished(ctx, "eva", project, usedFn, runA, v); err != nil {
		t.Fatal(err)
	}
	// The end is only logged once, and a run stopped before Start has one too.
	for _, run := range []string{runA, runB, runB} {
		if err := e.Stopped(ctx, "eva", project, run); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := e.events(), "enabled authorized started rejected rejected rejected result stopped"; got != want {
		t.Errorf("events = %s, want %s", got, want)
	}
	v.Reason = "Not a code"
	wantReason(t, e.Finished(ctx, "eva", project, usedFn, runB, v), InvalidResult)
	wantReason(t, e.Stopped(ctx, "eva", project, "x"), InvalidRun)
}

func TestStartRepeatsTheCheck(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		change func(e *env, id string)
		want   Reason
	}{
		"revoked":  {func(e *env, id string) { _ = e.Revoke(ctx, project, "ana", id) }, NotAuthorized},
		"disabled": {func(e *env, _ string) { _ = e.Disable(ctx, project, "ana") }, NotEnabled},
		"expired":  {func(e *env, _ string) { e.clock.set(start.Add(DefaultTTL)) }, Expired},
		"clock":    {func(e *env, _ string) { e.clock.set(start.Add(-time.Hour)) }, ClockBehind},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.enable()
			g := e.authorize(grant())
			if _, err := e.Check(ctx, check()); err != nil {
				t.Fatal(err)
			}
			c.change(e, g.ID)
			_, err := e.Start(ctx, "eva", check(), runA, "example")
			wantReason(t, err, c.want)
			if strings.Contains(e.events(), "started") {
				t.Error("the start was logged")
			}
		})
	}
	e := setup(t)
	e.enable()
	e.authorize(grant())
	_, err := e.Start(ctx, "", check(), runA, "example")
	wantReason(t, err, InvalidActor)
	_, err = e.Start(ctx, "eva", check(), "x", "example")
	wantReason(t, err, InvalidRun)
	e.store.Close()
	if _, err := e.Start(ctx, "eva", check(), runA, "example"); !errors.Is(err, ErrDenied) {
		t.Errorf("a start that was not logged was allowed: %v", err)
	}
}

func TestReplayRefusesInvalidRuns(t *testing.T) {
	for name, forged := range map[string]store.PomEntry{
		"started without data": {Event: string(EventStarted), Data: `{}`},
		"stopped without run":  {Event: string(EventStopped), Data: `{}`},
		"unreadable":           {Event: string(EventStopped), Data: `{`},
		"unknown result":       {Event: string(EventResult), Data: `{"run":"` + runA + `","finding_id":"` + usedFn + `","image_digest":"` + image + `","check":"c","result":"safe"}`},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.enable()
			forged.At, forged.ProjectID, forged.Actor = start, project, "ana"
			if err := e.store.UpdatePomLog(context.Background(), func(store.PomLog) *store.PomEntry { return &forged }); err != nil {
				t.Fatal(err)
			}
			_, err := e.Check(context.Background(), check())
			wantReason(t, err, LogBroken)
		})
	}
}
