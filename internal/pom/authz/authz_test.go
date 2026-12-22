package authz

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

const (
	project = "0123456789ab"
	other   = "ba9876543210"
	route   = "/api/login"
)

var (
	image      = "sha256:" + strings.Repeat("a", 64)
	otherImage = "sha256:" + strings.Repeat("b", 64)
	usedFn     = strings.Repeat("1", 32)
	usedPkg    = strings.Repeat("2", 32)
	via        = strings.Repeat("3", 32)
	unused     = strings.Repeat("4", 32)
	unknown    = strings.Repeat("5", 32)
	noUsage    = strings.Repeat("6", 32)
	pypi       = strings.Repeat("7", 32)
	start      = time.Date(2026, 12, 21, 10, 0, 0, 123, time.UTC)
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

type env struct {
	*Authorizer
	t     *testing.T
	clock *clock
	store *store.SQLiteStore
	path  string
}

func saveScan(t *testing.T, s *store.SQLiteStore, projectID, scanID string, at time.Time, all ...findings.Finding) {
	t.Helper()
	ctx := context.Background()
	if err := s.SaveProject(ctx, store.Project{ID: projectID, Path: "/" + projectID, Name: "demo"}); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"findings": map[string]any{"findings": all}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateScan(ctx, store.ScanRecord{ID: scanID, ProjectID: projectID, Scope: "autorizado", Status: store.ScanCompleted, CreatedAt: at, Result: raw}); err != nil {
		t.Fatal(err)
	}
}

func finding(id, ecosystem string, usage *findings.Usage) findings.Finding {
	return findings.Finding{ID: id, ComponentID: "c", VulnID: "v", Agent: "a", Ecosystem: ecosystem, Severity: findings.High, Status: findings.Candidate,
		Evidence: []findings.Evidence{{Kind: findings.Advisory}}, Usage: usage}
}

func sample() []findings.Finding {
	at := []findings.UsageLocation{{File: "a.js", Line: 1}}
	return []findings.Finding{
		finding(usedFn, "npm", &findings.Usage{State: findings.FunctionUsed, Function: "f", Locations: at}),
		finding(usedPkg, "npm", &findings.Usage{State: findings.PackageUsed, Locations: at}),
		finding(via, "npm", &findings.Usage{State: findings.ViaDependency, Via: "x", Locations: at}),
		finding(unused, "npm", &findings.Usage{State: findings.NotFound}),
		finding(unknown, "npm", &findings.Usage{State: findings.UsageUnknown, Reason: "x"}),
		finding(noUsage, "npm", nil),
		finding(pypi, "PyPI", &findings.Usage{State: findings.PackageUsed, Locations: at}),
	}
}

func setup(t *testing.T) *env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pim.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	c := &clock{t: start}
	saveScan(t, s, project, "s1", start, sample()...)
	saveScan(t, s, other, "s2", start, sample()...)
	return &env{New(s, c.now), t, c, s, path}
}

func (e *env) enable() {
	e.t.Helper()
	if err := e.Enable(context.Background(), project, "ana", "demo", "es"); err != nil {
		e.t.Fatal(err)
	}
}

func grant() GrantRequest {
	return GrantRequest{ProjectID: project, AuthorizedBy: "ana", ImageDigest: image, FindingIDs: []string{usedPkg, usedFn, usedFn}, Route: route, TTL: DefaultTTL}
}

func check() CheckRequest {
	return CheckRequest{ProjectID: project, ImageDigest: image, FindingID: usedFn, Route: route}
}

func (e *env) authorize(r GrantRequest) Authorization {
	e.t.Helper()
	g, err := e.Authorize(context.Background(), r)
	if err != nil {
		e.t.Fatal(err)
	}
	return g
}

func (e *env) sql(statement string) {
	e.t.Helper()
	db, err := sql.Open("sqlite", e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		e.t.Fatal(err)
	}
}

func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	var denied *DeniedError
	if !errors.Is(err, ErrDenied) || !errors.As(err, &denied) || denied.Reason != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

// refused also requires the refusal to be the last entry of the log.
func (e *env) refused(err error, action Action, want Reason) {
	e.t.Helper()
	wantReason(e.t, err, want)
	log, err := e.store.PomLog(context.Background())
	if err != nil || len(log.Entries) == 0 {
		e.t.Fatalf("log: %v, %d entries", err, len(log.Entries))
	}
	last := log.Entries[len(log.Entries)-1]
	var d rejectedData
	if err := json.Unmarshal([]byte(last.Data), &d); err != nil {
		e.t.Fatal(err)
	}
	if Event(last.Event) != EventRejected || d.Action != action || d.Reason != want {
		e.t.Fatalf("refusal not logged: %+v", last)
	}
}

func TestCheckAllowsExactMatch(t *testing.T) {
	e := setup(t)
	e.enable()
	g := e.authorize(grant())
	if g.ExpiresAt != start.Add(24*time.Hour) || len(g.FindingIDs) != 2 {
		t.Fatalf("authorization: %+v", g)
	}
	for _, id := range []string{usedFn, usedPkg} {
		r := check()
		r.FindingID = id
		got, err := e.Check(context.Background(), r)
		if err != nil || got.ID != g.ID || got.AuthorizedBy != "ana" || !got.ExpiresAt.Equal(g.ExpiresAt) || !got.IssuedAt.Equal(start) {
			t.Fatalf("check: %+v %v", got, err)
		}
	}
}

func TestCheckRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*CheckRequest)
		want   Reason
	}{
		"other project":   {func(r *CheckRequest) { r.ProjectID = other }, NotEnabled},
		"other image":     {func(r *CheckRequest) { r.ImageDigest = otherImage }, ImageMismatch},
		"other finding":   {func(r *CheckRequest) { r.FindingID = via }, FindingMismatch},
		"other route":     {func(r *CheckRequest) { r.Route = "/api/logout" }, RouteMismatch},
		"trailing slash":  {func(r *CheckRequest) { r.Route += "/" }, RouteMismatch},
		"route case":      {func(r *CheckRequest) { r.Route = "/API/login" }, RouteMismatch},
		"empty":           {func(r *CheckRequest) { *r = CheckRequest{} }, InvalidProject},
		"tag":             {func(r *CheckRequest) { r.ImageDigest = "app:latest" }, InvalidImage},
		"no finding":      {func(r *CheckRequest) { r.FindingID = "" }, InvalidFinding},
		"route with host": {func(r *CheckRequest) { r.Route = "//host/x" }, InvalidRoute},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.enable()
			e.authorize(grant())
			r := check()
			c.change(&r)
			g, err := e.Check(context.Background(), r)
			e.refused(err, ActionCheck, c.want)
			if g.ID != "" {
				t.Fatal("refusal returned an authorization")
			}
		})
	}
}

// Two authorizations must not add up to one that nobody gave.
func TestCheckDoesNotCombineAuthorizations(t *testing.T) {
	e := setup(t)
	e.enable()
	a, b := grant(), grant()
	a.Route = "/a"
	b.ImageDigest = otherImage
	e.authorize(a)
	e.authorize(b)
	_, err := e.Check(context.Background(), check())
	e.refused(err, ActionCheck, RouteMismatch)
}

func TestScanAuthorizationIsNotEnough(t *testing.T) {
	e := setup(t) // the project has a completed, authorized scan
	_, err := e.Check(context.Background(), check())
	e.refused(err, ActionCheck, NotEnabled)
	e.enable()
	_, err = e.Check(context.Background(), check())
	e.refused(err, ActionCheck, NotAuthorized)
}

func TestExpiryIsExact(t *testing.T) {
	e := setup(t)
	e.enable()
	r := grant()
	r.TTL = MaxTTL
	g := e.authorize(r)
	e.clock.set(g.ExpiresAt.Add(-1))
	if _, err := e.Check(context.Background(), check()); err != nil {
		t.Fatal(err)
	}
	e.clock.set(g.ExpiresAt)
	_, err := e.Check(context.Background(), check())
	e.refused(err, ActionCheck, Expired)
}

func TestClockBehindLog(t *testing.T) {
	e := setup(t)
	e.enable()
	g := e.authorize(grant())
	e.clock.set(start.Add(-1))
	// Twice: logging the first refusal with the slow clock must not lower the bar.
	for range 2 {
		_, err := e.Check(context.Background(), check())
		e.refused(err, ActionCheck, ClockBehind)
	}
	_, err := e.Authorize(context.Background(), grant())
	e.refused(err, ActionAuthorize, ClockBehind)
	e.refused(e.Enable(context.Background(), project, "ana", "demo", "es"), ActionEnable, ClockBehind)
	if s, err := e.Status(context.Background(), project); err != nil || !s.ClockBehind {
		t.Fatalf("status: %+v %v", s, err)
	}
	// Withdrawing permissions never depends on the clock.
	if err := e.Revoke(context.Background(), project, "ana", g.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Disable(context.Background(), project, "ana"); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizeRefusals(t *testing.T) {
	ids := func(ids ...string) func(*GrantRequest) { return func(r *GrantRequest) { r.FindingIDs = ids } }
	for name, c := range map[string]struct {
		change func(*GrantRequest)
		want   Reason
	}{
		"project":         {func(r *GrantRequest) { r.ProjectID = "x" }, InvalidProject},
		"no actor":        {func(r *GrantRequest) { r.AuthorizedBy = " " }, InvalidActor},
		"actor escape":    {func(r *GrantRequest) { r.AuthorizedBy = "a\x1b[2J" }, InvalidActor},
		"actor long":      {func(r *GrantRequest) { r.AuthorizedBy = strings.Repeat("a", 201) }, InvalidActor},
		"tag":             {func(r *GrantRequest) { r.ImageDigest = "app:latest" }, InvalidImage},
		"name and digest": {func(r *GrantRequest) { r.ImageDigest = "app@" + image }, InvalidImage},
		"short digest":    {func(r *GrantRequest) { r.ImageDigest = image[:70] }, InvalidImage},
		"upper digest":    {func(r *GrantRequest) { r.ImageDigest = "sha256:" + strings.Repeat("A", 64) }, InvalidImage},
		"digest newline":  {func(r *GrantRequest) { r.ImageDigest += "\n" }, InvalidImage},
		"no findings":     {ids(), InvalidFinding},
		"bad finding":     {ids(usedFn, "x"), InvalidFinding},
		"URL":             {func(r *GrantRequest) { r.Route = "http://10.0.0.1/api" }, InvalidRoute},
		"zero TTL":        {func(r *GrantRequest) { r.TTL = 0 }, InvalidTTL},
		"negative TTL":    {func(r *GrantRequest) { r.TTL = -1 }, InvalidTTL},
		"long TTL":        {func(r *GrantRequest) { r.TTL = MaxTTL + 1 }, InvalidTTL},
		"no scan":         {func(r *GrantRequest) { r.ProjectID = "ffffffffffff" }, NoScan},
		"not in scan":     {ids(strings.Repeat("9", 32)), FindingNotInScan},
		"via dependency":  {ids(usedFn, via), FindingNotEligible},
		"not found":       {ids(unused), FindingNotEligible},
		"usage unknown":   {ids(unknown), FindingNotEligible},
		"no usage":        {ids(noUsage), FindingNotEligible},
		"not npm":         {ids(pypi), FindingNotEligible},
		"not enabled":     {func(r *GrantRequest) { r.ProjectID = other }, NotEnabled},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.enable()
			r := grant()
			c.change(&r)
			_, err := e.Authorize(context.Background(), r)
			e.refused(err, ActionAuthorize, c.want)
			if s, err := e.Status(context.Background(), project); err != nil || len(s.Authorizations) != 0 {
				t.Fatalf("something was authorized: %+v %v", s, err)
			}
		})
	}
}

func TestAuthorizeUsesLatestCompletedScan(t *testing.T) {
	e := setup(t)
	e.enable()
	saveScan(t, e.store, project, "new", start.Add(time.Hour), sample()[1])
	_, err := e.Authorize(context.Background(), grant())
	e.refused(err, ActionAuthorize, FindingNotInScan)

	saveScan(t, e.store, project, "newer", start.Add(2*time.Hour), sample()[0], sample()[0])
	_, err = e.Authorize(context.Background(), grant())
	e.refused(err, ActionAuthorize, ScanUnreadable)

	e.sql(`UPDATE scans SET result_json='{' WHERE id='newer'`)
	_, err = e.Authorize(context.Background(), grant())
	e.refused(err, ActionAuthorize, ScanUnreadable)
}

func TestRoutes(t *testing.T) {
	for _, r := range []string{"/", "/api/login", "/api/users/1", "/a%20b", "/caf%C3%A9", "/rest/x;v=1", "/@scope/pkg"} {
		if !validRoute(r) {
			t.Errorf("%q refused", r)
		}
	}
	for _, r := range []string{"", "api", "http://h/x", "HTTPS://h", "//h/x", "/a//b", `/a\b`, `\\h\x`, "/a\nb", "/a\x00", "/a\x7f", "/a b", "/a?b=1", "/a#b",
		"/..", "/a/../b", "/./a", "/%2e%2e/a", "/%2Fh/x", "/a%5cb", "/a%0d%0ab", "/a%00", "/%zz", "/%", "/%ff", "/é", "10.0.0.1/x", "/" + strings.Repeat("a", maxRoute)} {
		if validRoute(r) {
			t.Errorf("%q accepted", r)
		}
	}
}

func TestEnable(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	for _, typed := range []string{"", "Demo", "demo ", "yes"} {
		e.refused(e.Enable(ctx, project, "ana", typed, "es"), ActionEnable, ConfirmationMismatch)
	}
	e.refused(e.Enable(ctx, "ffffffffffff", "ana", "demo", "es"), ActionEnable, UnknownProject)
	e.refused(e.Enable(ctx, project, "", "demo", "es"), ActionEnable, InvalidActor)
	e.refused(e.Enable(ctx, project, "ana", "demo", "fr"), ActionEnable, InvalidLanguage)
	e.refused(e.Reject(ctx, project, "ana", ActionEnable, NotInteractive), ActionEnable, NotInteractive)
	if s, err := e.Status(ctx, project); err != nil || s.Enabled {
		t.Fatalf("enabled by a refusal: %+v %v", s, err)
	}
	e.enable()
	if s, err := e.Status(ctx, project); err != nil || !s.Enabled {
		t.Fatalf("status: %+v %v", s, err)
	}
	if s, err := e.Status(ctx, other); err != nil || s.Enabled {
		t.Fatalf("another project was enabled: %+v %v", s, err)
	}
}

func TestDisableVoidsAuthorizations(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.refused(e.Disable(ctx, project, "ana"), ActionDisable, NotEnabled)
	e.enable()
	e.authorize(grant())
	if err := e.Disable(ctx, project, "ana"); err != nil {
		t.Fatal(err)
	}
	_, err := e.Check(ctx, check())
	e.refused(err, ActionCheck, NotEnabled)
	e.enable()
	_, err = e.Check(ctx, check())
	e.refused(err, ActionCheck, NotAuthorized)
}

func TestRevoke(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.enable()
	first, second := e.authorize(grant()), e.authorize(grant())
	if err := e.Enable(ctx, other, "ana", "demo", "es"); err != nil {
		t.Fatal(err)
	}
	e.refused(e.Revoke(ctx, other, "ana", first.ID), ActionRevoke, UnknownAuthorization)
	if err := e.Revoke(ctx, project, "ana", first.ID); err != nil {
		t.Fatal(err)
	}
	e.refused(e.Revoke(ctx, project, "ana", first.ID), ActionRevoke, UnknownAuthorization)
	if g, err := e.Check(ctx, check()); err != nil || g.ID != second.ID {
		t.Fatalf("check: %+v %v", g, err)
	}
	if err := e.Revoke(ctx, project, "ana", second.ID); err != nil {
		t.Fatal(err)
	}
	_, err := e.Check(ctx, check())
	e.refused(err, ActionCheck, NotAuthorized)
}

func TestRefusalsNeverLogInvalidValues(t *testing.T) {
	e := setup(t)
	r := check()
	r.Route, r.ImageDigest, r.FindingID, r.ProjectID = "http://user:hunter2@host/", "hunter2", "hunter2", "hunter2"
	_, err := e.Check(context.Background(), r)
	wantReason(t, err, InvalidProject)
	log, err := e.Log(context.Background())
	if err != nil || len(log.Entries) != 1 {
		t.Fatalf("log: %+v %v", log, err)
	}
	if raw, _ := json.Marshal(log); strings.Contains(string(raw), "hunter2") {
		t.Fatalf("invalid value logged: %s", raw)
	}
}

func TestBrokenLogDeniesEverything(t *testing.T) {
	const unlock = `DROP TRIGGER pom_log_no_update; DROP TRIGGER pom_log_no_delete; DROP TRIGGER pom_log_head_no_delete;`
	for name, change := range map[string]string{
		"altered":      `UPDATE pom_log SET data=replace(data,'/api/login','/api/other')`,
		"removed":      `DELETE FROM pom_log WHERE seq=1`,
		"cut":          `DELETE FROM pom_log WHERE seq=(SELECT max(seq) FROM pom_log)`,
		"head removed": `DELETE FROM pom_log_head`,
		"dropped":      `DROP TABLE pom_log`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e := setup(t)
			e.enable()
			g := e.authorize(grant())
			// A revocation at the end is what someone would want to cut.
			second := e.authorize(grant())
			if err := e.Revoke(ctx, project, "ana", second.ID); err != nil {
				t.Fatal(err)
			}
			e.sql(unlock + change)
			for range 2 {
				if _, err := e.Check(ctx, check()); !errors.Is(err, ErrDenied) {
					t.Fatalf("check: %v", err)
				}
			}
			if _, err := e.Authorize(ctx, grant()); !errors.Is(err, ErrDenied) {
				t.Fatalf("authorize: %v", err)
			}
			if err := e.Enable(ctx, project, "ana", "demo", "es"); !errors.Is(err, ErrDenied) {
				t.Fatalf("enable: %v", err)
			}
			if err := e.Revoke(ctx, project, "ana", g.ID); !errors.Is(err, ErrDenied) {
				t.Fatalf("revoke: %v", err)
			}
			if name == "dropped" {
				return
			}
			if _, err := e.Log(ctx); !errors.Is(err, store.ErrPomLogBroken) {
				t.Fatalf("log: %v", err)
			}
			if _, err := e.Status(ctx, project); !errors.Is(err, store.ErrPomLogBroken) {
				t.Fatalf("status: %v", err)
			}
			_, err := e.Check(ctx, check())
			wantReason(t, err, LogBroken)
		})
	}
}

// Entries with valid hashes but contents nobody should have written.
func TestReplayRefusesInvalidEntries(t *testing.T) {
	for name, forged := range map[string]store.PomEntry{
		"unknown event":     {Event: "surprise", Data: `{}`},
		"no data":           {Event: string(EventAuthorized)},
		"tag":               {Event: string(EventAuthorized), Data: `{"id":"x","image_digest":"app:latest","finding_ids":["` + usedFn + `"],"route":"/","expires_at":"2026-12-22T00:00:00Z"}`},
		"far expiry":        {Event: string(EventAuthorized), Data: `{"id":"x","image_digest":"` + image + `","finding_ids":["` + usedFn + `"],"route":"/","expires_at":"2036-12-22T00:00:00Z"}`},
		"unknown revoked":   {Event: string(EventRevoked), Data: `{"id":"x"}`},
		"revoked, bad data": {Event: string(EventRevoked), Data: `{`},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.enable()
			e.authorize(grant())
			forged.At, forged.ProjectID, forged.Actor = start, project, "ana"
			if err := e.store.UpdatePomLog(context.Background(), func(store.PomLog) *store.PomEntry { return &forged }); err != nil {
				t.Fatal(err)
			}
			_, err := e.Check(context.Background(), check())
			wantReason(t, err, LogBroken)
		})
	}
}

func TestCheckDeniesOnFailure(t *testing.T) {
	e := setup(t)
	e.enable()
	e.authorize(grant())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Check(ctx, check()); !errors.Is(err, ErrDenied) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	e.store.Close()
	if _, err := e.Check(context.Background(), check()); !errors.Is(err, ErrDenied) {
		t.Fatalf("closed store: %v", err)
	}
	var none *Authorizer
	if _, err := none.Check(context.Background(), check()); !errors.Is(err, ErrDenied) {
		t.Fatalf("nil: %v", err)
	}
}

// Several processes authorize, check and disable at once: the chain must hold,
// and nothing may be allowed once Disable has returned.
func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.enable()
	e.authorize(grant())
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 3 {
		s, err := store.Open(e.path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		a := New(s, e.clock.now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 8 {
				var disabled bool
				select {
				case <-stop:
					disabled = true
				default:
				}
				if _, err := a.Check(ctx, check()); err == nil && disabled {
					t.Error("allowed after Disable")
				} else if err != nil && !errors.Is(err, ErrDenied) {
					t.Error(err)
				}
				if _, err := a.Authorize(ctx, grant()); err == nil && disabled {
					t.Error("authorized after Disable")
				}
			}
		}()
	}
	if err := e.Disable(ctx, project, "ana"); err != nil {
		t.Error(err)
	}
	close(stop)
	wg.Wait()
	if _, err := e.Log(ctx); err != nil {
		t.Fatal(err)
	}
	if s, err := e.Status(ctx, project); err != nil || s.Enabled || len(s.Authorizations) != 0 {
		t.Fatalf("status: %+v %v", s, err)
	}
}

func TestLegalText(t *testing.T) {
	for lang, wants := range map[string][]string{
		"es": {"pendiente de revisión legal", "permiso escrito", "sin datos reales", "no es una barrera total", "Ley 30096", "No es asesoría legal"},
		"en": {"pending legal review", "written permission", "without real data", "not a complete barrier", "Law 30096", "not legal advice"},
	} {
		text, ok := LegalText(lang)
		if !ok {
			t.Fatalf("no text in %s", lang)
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q", lang, want)
			}
		}
	}
	if _, ok := LegalText("fr"); ok {
		t.Error("unexpected language")
	}
}
