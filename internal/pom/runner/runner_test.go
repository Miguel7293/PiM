package runner

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/pom/client"
	"github.com/Miguel7293/PiM/internal/pom/sandbox"
	"github.com/Miguel7293/PiM/internal/store"
)

const (
	project  = "0123456789ab"
	pkg      = "pim-example-echo"
	route    = "/echo"
	manifest = "/node_modules/" + pkg + "/package.json"
)

var (
	findingID   = strings.Repeat("1", 32)
	unlisted    = strings.Repeat("2", 32)
	runID       = strings.Repeat("a", 32)
	copyImage   = "sha256:" + strings.Repeat("c", 64)
	clientImage = "sha256:" + strings.Repeat("d", 64)
)

func example(t testing.TB) *checks.Catalog {
	t.Helper()
	return parse(t, exampleSource(t))
}

// exampleAbsent is the example with a check whose effect is that its marker does
// not appear.
func exampleAbsent(t testing.TB) *checks.Catalog {
	t.Helper()
	raw := exampleSource(t)
	present := []byte(`"marker": "present"`)
	i := bytes.LastIndex(raw, present)
	if i < 0 {
		t.Fatal("the example does not expect a marker")
	}
	return parse(t, slices.Concat(raw[:i], []byte(`"marker": "absent"`), raw[i+len(present):]))
}

func exampleSource(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "checks", "testdata", "example.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(t testing.TB, raw []byte) *checks.Catalog {
	t.Helper()
	c, err := checks.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// setup saves a scan with two findings, only one with a check, and authorizes
// both for one image.
func setup(t *testing.T, path, imageID string) (*store.SQLiteStore, *authz.Authorizer, authz.Authorization) {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	one := findings.Finding{ID: findingID, ComponentID: "c", VulnID: "CVE-0000-0000", Aliases: []string{"GHSA-xxxx-xxxx-xxxx"}, Agent: "a",
		Ecosystem: "npm", Package: pkg, Version: "0.0.1", Severity: findings.High, Status: findings.Candidate,
		Evidence: []findings.Evidence{{Kind: findings.Advisory}},
		Usage:    &findings.Usage{State: findings.PackageUsed, Locations: []findings.UsageLocation{{File: "a.js", Line: 1}}}}
	two := one
	two.ID, two.VulnID, two.Aliases = unlisted, "CVE-0000-0001", nil
	raw, err := json.Marshal(map[string]any{"findings": map[string]any{"findings": []findings.Finding{one, two}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		s.SaveProject(ctx, store.Project{ID: project, Path: "/p", Name: "demo"}),
		s.CreateScan(ctx, store.ScanRecord{ID: "s", ProjectID: project, Status: store.ScanCompleted, Result: raw}),
	); err != nil {
		t.Fatal(err)
	}
	a := authz.New(s, nil)
	if err := a.Enable(ctx, project, "ana", "demo", "es"); err != nil {
		t.Fatal(err)
	}
	g, err := a.Authorize(ctx, authz.GrantRequest{ProjectID: project, AuthorizedBy: "ana", ImageDigest: imageID,
		FindingIDs: []string{findingID, unlisted}, Route: route, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return s, a, g
}

func request() Request {
	return Request{ProjectID: project, Actor: "eva", Image: copyImage, ClientImage: clientImage, FindingID: findingID, Route: route, Manifest: manifest}
}

// saved returns the validation of the finding in the stored scan.
func saved(t *testing.T, s *store.SQLiteStore) *findings.Validation {
	t.Helper()
	_, f, err := (&Runner{store: s}).finding(context.Background(), project, findingID)
	if err != nil {
		t.Fatal(err)
	}
	return f.Validation
}

// events returns the log after the first two entries, which are the permission.
func events(t *testing.T, a *authz.Authorizer) string {
	t.Helper()
	log, err := a.Log(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, e := range log.Entries[2:] {
		all = append(all, e.Event)
	}
	return strings.Join(all, " ")
}

// fake is an engine with a single run. It records its calls, and fail holds the
// errors of each one.
type fake struct {
	calls   []string
	fail    map[string]error
	during  map[string]func()
	id      string
	ports   []int
	version string
	state   sandbox.CopyState
	report  string
	plan    client.Plan
	reason  error
	stale   []string
	ctx     context.Context
}

func (f *fake) call(name string) error {
	f.calls = append(f.calls, name)
	if do := f.during[name]; do != nil {
		do()
	}
	return f.fail[name]
}

func (f *fake) CleanStale(context.Context) (sandbox.Leftovers, error) {
	return sandbox.Leftovers{Removed: f.stale, Warnings: []string{"left alone"}}, f.call("clean")
}

func (f *fake) Image(_ context.Context, id string) (image, error) {
	if id == copyImage {
		return image{id: f.id, ports: f.ports}, f.call("image")
	}
	return image{id: id}, f.call("client image")
}

func (f *fake) OfficialImage(_ context.Context, version string) (image, error) {
	return image{}, f.call("official " + version)
}

func (f *fake) NewRun(ctx context.Context, _ time.Duration) (run, error) {
	f.ctx = ctx
	return f, f.call("new")
}
func (f *fake) Runs() ([]string, error)                    { return []string{runID, strings.Repeat("b", 32)}, nil }
func (f *fake) StopRun(_ context.Context, id string) error { return f.call("stop " + id[:1]) }
func (f *fake) ID() string                                 { return runID }

func (f *fake) Prepare(s sandbox.Spec) error {
	if err := json.Unmarshal([]byte(s.ClientArgs[0]), &f.plan); err != nil {
		return err
	}
	return f.call("prepare")
}
func (f *fake) InstalledVersion(string, string) (string, error) { return f.version, f.call("version") }
func (f *fake) Execute() ([]byte, error)                        { return []byte(f.report), f.call("execute") }
func (f *fake) CopyState() (sandbox.CopyState, error)           { return f.state, f.fail["state"] }
func (f *fake) Stop() error                                     { return f.call("stop") }
func (f *fake) Err() error {
	if f.reason == nil && f.ctx.Err() != nil {
		return context.Cause(f.ctx)
	}
	return f.reason
}

func report(control, check string) string {
	return `{"ready":true,"control":` + control + `,"check":` + check + "}\n"
}

const (
	control  = `{"Status":200,"Marker":true,"ControlMarker":true}`
	with     = `{"Status":200,"Marker":true,"ControlMarker":false}`
	without  = `{"Status":200,"Marker":false,"ControlMarker":false}`
	repeated = `{"Status":200,"Marker":false,"ControlMarker":true}`
	missing  = `{"Status":404,"Marker":false,"ControlMarker":false}`
)

type env struct {
	*Runner
	*fake
	grant  authz.Authorization
	cancel context.CancelFunc
	ctx    context.Context
	db     string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := filepath.Join(t.TempDir(), "pim.db")
	s, a, g := setup(t, db, copyImage)
	f := &fake{id: copyImage, ports: []int{3000}, version: "0.0.1", state: sandbox.CopyState{Running: true},
		report: report(control, with), fail: map[string]error{}, during: map[string]func(){}}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := &Runner{store: s, auth: a, catalog: example(t), now: time.Now}
	r.open = func(context.Context) (engine, error) { return f, f.call("open") }
	return &env{r, f, g, cancel, ctx, db}
}

func (e *env) called(name string) bool { return slices.Contains(e.calls, name) }

func TestResults(t *testing.T) {
	failed := errors.New("failed")
	for name, c := range map[string]struct {
		change func(*env)
		result findings.ValidationResult
		reason string
	}{
		"confirmed":            {func(*env) {}, findings.Confirmed, ""},
		"refuted":              {func(e *env) { e.report = report(control, without) }, findings.Refuted, ""},
		"wrong route":          {func(e *env) { e.report = report(missing, missing) }, "", checks.ReasonControlUnexpectedStatus},
		"no control":           {func(e *env) { e.report = report("null", "null") }, "", checks.ReasonControlMissing},
		"no check":             {func(e *env) { e.report = report(control, "null") }, "", checks.ReasonCheckMissing},
		"repeated control":     {func(e *env) { e.report = report(control, repeated) }, "", checks.ReasonCheckRepeatsControl},
		"repeated, absent":     {func(e *env) { e.catalog, e.report = exampleAbsent(t), report(control, repeated) }, "", checks.ReasonCheckRepeatsControl},
		"confirmed, absent":    {func(e *env) { e.catalog, e.report = exampleAbsent(t), report(control, without) }, findings.Confirmed, ""},
		"old report":           {func(e *env) { e.catalog, e.report = exampleAbsent(t), report(control, `{"Status":200,"Marker":false}`) }, "", ReasonClientReportInvalid},
		"contradictory report": {func(e *env) { e.report = report(with, with) }, "", ReasonClientReportInvalid},
		"hostile report":       {func(e *env) { e.report = "x" }, "", ReasonClientReportInvalid},
		"two reports":          {func(e *env) { e.report += e.report }, "", ReasonClientReportInvalid},
		"not ready":            {func(e *env) { e.report = `{"ready":false,"control":null,"check":null}` + "\n" }, "", ReasonCopyNotReady},
		"copy ended":           {func(e *env) { e.fail["execute"], e.state = failed, sandbox.CopyState{} }, "", ReasonCopyNotRunning},
		"copy without memory":  {func(e *env) { e.fail["execute"], e.state = failed, sandbox.CopyState{OutOfMemory: true} }, "", ReasonCopyOutOfMemory},
		"client failed":        {func(e *env) { e.fail["execute"] = failed }, "", ReasonClientFailed},
		"client time":          {func(e *env) { e.fail["execute"] = sandbox.ErrClientTimeLimit }, "", ReasonTimeLimit},
		"run time":             {func(e *env) { e.during["execute"] = func() { e.reason = sandbox.ErrTimeLimit } }, "", ReasonTimeLimit},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c.change(e)
			started := ""
			req := request()
			req.OnRun = func(id string) { started = id }
			out, err := e.Run(e.ctx, req)
			if err != nil || out.Validation == nil {
				t.Fatalf("outcome = %+v, %v", out, err)
			}
			if c.result == "" {
				c.result = findings.Inconclusive
			}
			v := *out.Validation
			if v.Result != c.result || v.Reason != c.reason || v.Check != "example-echo" || v.ImageDigest != copyImage || v.AuthorizedBy != "ana" || v.At == nil {
				t.Errorf("validation = %+v", v)
			}
			if got := saved(t, e.store); got == nil || got.Result != v.Result || got.Reason != v.Reason || !got.At.Equal(*v.At) {
				t.Errorf("saved = %+v", got)
			}
			if got := events(t, e.auth); got != "started result" {
				t.Errorf("events = %s", got)
			}
			if !e.called("stop") || started != runID || !slices.Equal(out.Warnings, []string{"left alone"}) {
				t.Errorf("calls = %v, run = %s, warnings = %v", e.calls, started, out.Warnings)
			}
			if e.plan.Port != 3000 || e.plan.Route != route || e.plan.Markers.Validate() != nil {
				t.Errorf("plan = %+v", e.plan)
			}
		})
	}
}

// An attempt that proves nothing does not hide what was confirmed, but it is
// always in the log.
func TestInconclusiveKeepsConfirmed(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		image, report string
		kept          bool
	}{
		"inconclusive":              {copyImage, report(control, "null"), true},
		"inconclusive, other image": {clientImage, report(control, "null"), false},
		"refuted":                   {copyImage, report(control, without), false},
		"confirmed again":           {copyImage, report(control, with), false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			before := findings.Validation{Result: findings.Confirmed, ImageDigest: c.image, At: &at}
			if _, err := e.store.SaveValidation(t.Context(), "s", findingID, before); err != nil {
				t.Fatal(err)
			}
			e.report = c.report
			out, err := e.Run(e.ctx, request())
			if err != nil || out.Validation == nil {
				t.Fatalf("outcome = %+v, %v", out, err)
			}
			want := *out.Validation
			if c.kept {
				want = before
				if out.Validation.Result != findings.Inconclusive || out.Kept == nil || !reflect.DeepEqual(*out.Kept, before) {
					t.Errorf("outcome = %+v, kept %+v", out.Validation, out.Kept)
				}
			} else if out.Kept != nil {
				t.Errorf("kept = %+v", out.Kept)
			}
			if got := saved(t, e.store); got == nil || !reflect.DeepEqual(*got, want) {
				t.Errorf("saved = %+v, want %+v", got, want)
			}
			if got := events(t, e.auth); got != "started result" {
				t.Errorf("events = %s", got)
			}
			log, err := e.auth.Log(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if last := log.Entries[len(log.Entries)-1]; !strings.Contains(last.Data, `"`+string(out.Validation.Result)+`"`) {
				t.Errorf("logged = %s, want the attempt", last.Data)
			}
		})
	}
}

// Every step that fails must prevent the execution, and whatever was prepared
// must be destroyed.
func TestNothingRunsAfterAFailure(t *testing.T) {
	ctx := context.Background()
	failed := errors.New("failed")
	fail := func(step string) func(*env, *Request) {
		return func(e *env, _ *Request) { e.fail[step] = failed }
	}
	for name, c := range map[string]struct {
		change func(*env, *Request)
		last   string // The last call; empty if the engine is not even opened.
		reason string // Of the saved result, if there is one.
		events string
	}{
		"actor":              {func(_ *env, r *Request) { r.Actor = "" }, "", "", ""},
		"image by tag":       {func(_ *env, r *Request) { r.Image = "app:latest" }, "", "", ""},
		"route with host":    {func(_ *env, r *Request) { r.Route = "//example.com/" }, "", "", ""},
		"port":               {func(_ *env, r *Request) { r.Port = 70000 }, "", "", ""},
		"relative manifest":  {func(_ *env, r *Request) { r.Manifest = "package.json" }, "", "", ""},
		"other manifest":     {func(_ *env, r *Request) { r.Manifest = "/node_modules/other/package.json" }, "", "", ""},
		"other project":      {func(_ *env, r *Request) { r.ProjectID = "ba9876543210" }, "", "", ""},
		"unknown finding":    {func(_ *env, r *Request) { r.FindingID = strings.Repeat("9", 32) }, "", "", ""},
		"no check":           {func(_ *env, r *Request) { r.FindingID = unlisted }, "", "", ""},
		"unauthorized route": {func(_ *env, r *Request) { r.Route = "/other" }, "", "", "rejected"},
		"unauthorized image": {func(_ *env, r *Request) { r.Image = clientImage }, "", "", "rejected"},
		"open":               {fail("open"), "open", "", ""},
		"clean":              {fail("clean"), "clean", "", ""},
		"image":              {fail("image"), "image", "", ""},
		"another image":      {func(e *env, _ *Request) { e.id = clientImage }, "image", "", ""},
		"client image":       {fail("client image"), "client image", "", ""},
		"official image": {func(e *env, r *Request) { r.ClientImage, r.Version, e.fail["official 1.2.3"] = "", "v1.2.3", failed },
			"official 1.2.3", "", ""},
		"no port":             {func(e *env, _ *Request) { e.ports = nil }, "client image", "", ""},
		"two ports":           {func(e *env, _ *Request) { e.ports = []int{80, 81} }, "client image", "", ""},
		"undeclared port":     {func(_ *env, r *Request) { r.Port = 81 }, "client image", "", ""},
		"new run":             {fail("new"), "new", "", ""},
		"prepare":             {fail("prepare"), "stop", "", ""},
		"version":             {fail("version"), "stop", ReasonVersionUnreadable, "result"},
		"another version":     {func(e *env, _ *Request) { e.version = "0.0.2" }, "stop", ReasonVersionMismatch, "result"},
		"time before the run": {func(e *env, _ *Request) { e.fail["prepare"] = sandbox.ErrTimeLimit }, "stop", ReasonTimeLimit, "result"},
		"revoked meanwhile": {func(e *env, _ *Request) {
			e.during["version"] = func() { _ = e.auth.Revoke(ctx, project, "ana", e.grant.ID) }
		}, "stop", "", "revoked rejected"},
		"expired meanwhile": {func(e *env, _ *Request) {
			e.during["version"] = func() {
				e.auth = authz.New(e.store, func() time.Time { return time.Now().Add(2 * time.Hour) })
			}
		}, "stop", "", "rejected"},
		"log closed": {func(e *env, _ *Request) { e.during["version"] = func() { e.store.Close() } }, "stop", "", "-"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			req := request()
			c.change(e, &req)
			out, err := e.Run(e.ctx, req)
			if e.called("execute") {
				t.Fatalf("it was executed: %v", e.calls)
			}
			last := ""
			if len(e.calls) > 0 {
				last = e.calls[len(e.calls)-1]
			}
			if last != c.last {
				t.Errorf("calls = %v, want the last one %q", e.calls, c.last)
			}
			if c.events == "-" {
				if err == nil {
					t.Error("no error")
				}
				return
			}
			if got := events(t, e.auth); got != c.events {
				t.Errorf("events = %q, want %q", got, c.events)
			}
			got := saved(t, e.store)
			if c.reason == "" {
				if err == nil || got != nil || out.Validation != nil {
					t.Errorf("err = %v, saved = %+v; want an error and no result", err, got)
				}
				return
			}
			if err != nil || got == nil || got.Result != findings.Inconclusive || got.Reason != c.reason || got.AuthorizedBy != "ana" {
				t.Errorf("saved = %+v, %v", got, err)
			}
		})
	}
}

func TestVersionNotReviewed(t *testing.T) {
	e := newEnv(t)
	f := findings.Finding{Package: pkg, Version: "0.0.3"}
	entry, _ := e.catalog.Lookup("npm", pkg, "GHSA-xxxx-xxxx-xxxx")
	e.version, e.fake.ctx = "0.0.3", t.Context()
	a := attempt{Runner: e.Runner, run: e.fake, finding: f, entry: entry}
	if v, err := a.try(t.Context(), sandbox.Spec{ClientArgs: []string{"{}"}}); err != nil || v.Reason != ReasonVersionNotReviewed || e.called("execute") {
		t.Errorf("validation = %+v, %v", v, err)
	}
}

func TestStoppedRunHasNoResult(t *testing.T) {
	for _, step := range []string{"prepare", "version", "execute"} {
		for name, stop := range map[string]func(*env){
			"cancelled":          func(e *env) { e.cancel() },
			"stopped by another": func(e *env) { e.reason = sandbox.ErrStopped },
		} {
			t.Run(step+" "+name, func(t *testing.T) {
				e := newEnv(t)
				e.during[step] = func() {
					stop(e)
					e.fail[step] = e.Err()
					if step == "execute" {
						e.fail[step] = nil // The stop arrives with the answer.
					}
				}
				out, err := e.Run(e.ctx, request())
				if !errors.Is(err, ErrStopped) || out.Validation != nil || saved(t, e.store) != nil {
					t.Errorf("outcome = %+v, %v", out, err)
				}
				want := "stopped"
				if step == "execute" {
					want = "started stopped"
				} else if e.called("execute") {
					t.Error("it was executed")
				}
				if got := events(t, e.auth); got != want || !e.called("stop") {
					t.Errorf("events = %q, want %q; calls %v", got, want, e.calls)
				}
			})
		}
	}
}

// A result that the log cannot hold is reported, but not saved as if it were
// recorded.
func TestResultWithoutLogIsNotSaved(t *testing.T) {
	e := newEnv(t)
	e.during["execute"] = func() {
		db, err := sql.Open("sqlite", e.db)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`DROP TRIGGER pom_log_no_update; UPDATE pom_log SET actor='other' WHERE seq=1`); err != nil {
			t.Fatal(err)
		}
	}
	out, err := e.Run(e.ctx, request())
	var denied *authz.DeniedError
	if !errors.As(err, &denied) || denied.Reason != authz.LogBroken || out.Validation == nil || !e.called("stop") {
		t.Errorf("outcome = %+v, %v", out, err)
	}
	if got := saved(t, e.store); got != nil {
		t.Errorf("saved = %+v", got)
	}
}

func TestCleanupFailureIsReported(t *testing.T) {
	e := newEnv(t)
	e.fail["stop"] = errors.New("failed")
	out, err := e.Run(e.ctx, request())
	var cleanup *CleanupError
	if !errors.As(err, &cleanup) || cleanup.Run != runID || out.Validation == nil || saved(t, e.store) == nil {
		t.Errorf("outcome = %+v, %v", out, err)
	}
}

func TestStop(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if _, err := e.auth.Start(ctx, "eva", authz.CheckRequest{ProjectID: project, ImageDigest: copyImage, FindingID: findingID, Route: route}, runID, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Runner.Stop(ctx, "eva", strings.Repeat("f", 32)); !errors.Is(err, ErrUnknownRun) {
		t.Errorf("unknown run: %v", err)
	}
	e.fail["stop b"] = errors.New("failed")
	stopped, err := e.Runner.Stop(ctx, "eva", "")
	if !slices.Equal(stopped, []string{runID}) || !errors.As(err, new(*CleanupError)) {
		t.Errorf("stopped = %v, %v", stopped, err)
	}
	if got := events(t, e.auth); got != "started stopped" {
		t.Errorf("events = %s", got)
	}
}

// The end of a run whose PiM was killed is logged when its remains are removed.
func TestLeftoversAreLogged(t *testing.T) {
	e := newEnv(t)
	old := strings.Repeat("e", 32)
	if _, err := e.auth.Start(t.Context(), "eva", authz.CheckRequest{ProjectID: project, ImageDigest: copyImage, FindingID: findingID, Route: route}, old, "x"); err != nil {
		t.Fatal(err)
	}
	e.stale = []string{old, strings.Repeat("f", 32)}
	if _, err := e.Run(e.ctx, request()); err != nil {
		t.Fatal(err)
	}
	if got := events(t, e.auth); got != "started stopped started result" {
		t.Errorf("events = %s", got)
	}
}
