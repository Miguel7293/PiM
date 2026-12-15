package scans

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func openStore(t *testing.T, path string) *store.SQLiteStore {
	t.Helper()
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCreateWithoutManifest(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	svc := newService(t, s, newGate().execute)
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "README.md"), []byte("no manifest here\n"), 0600); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(createRequest{Target: target, Authorized: true})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	// The web translates this exact text; it must not list manifest names.
	if want := "target has no recognized manifest"; got["error"] != want {
		t.Fatalf("error = %q, want %q", got["error"], want)
	}
}

func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.22\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// gate is a fake pipeline: each scan reports that it started and then waits
// until released or cancelled.
type gate struct {
	started chan string
	release chan struct{}
}

func newGate() *gate { return &gate{started: make(chan string, 16), release: make(chan struct{})} }

func (g *gate) execute(ctx context.Context, scan *orchestrator.Scan, _ models.Model, sink orchestrator.Sink) error {
	sink.Emit(orchestrator.Event{ScanID: scan.ID, Agent: "fake", Kind: orchestrator.Started})
	g.started <- scan.ID
	select {
	case <-g.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	sink.Emit(orchestrator.Event{ScanID: scan.ID, Agent: "fake", Kind: orchestrator.Finished})
	return nil
}

func newService(t *testing.T, s *store.SQLiteStore, exec Executor) *Service {
	t.Helper()
	svc, err := New(Options{Store: s, Execute: exec})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func submit(t *testing.T, svc *Service, target string) string {
	t.Helper()
	id, err := svc.Submit(context.Background(), createRequest{Target: target, Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func waitStatus(t *testing.T, s *store.SQLiteStore, id string, want store.ScanStatus) store.ScanRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, ok, err := s.Scan(context.Background(), id)
		if err != nil || !ok {
			t.Fatalf("scan %s: %v %v", id, ok, err)
		}
		if r.Status == want {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %s is %s, want %s", id, r.Status, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitStarted(t *testing.T, g *gate) string {
	t.Helper()
	select {
	case id := <-g.started:
		return id
	case <-time.After(5 * time.Second):
		t.Fatal("no scan started")
		return ""
	}
}

func TestQueueRunsOneScanAtATime(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	target := project(t)
	first, second := submit(t, svc, target), submit(t, svc, target)
	if got := waitStarted(t, g); got != first {
		t.Fatalf("started %s, want the first scan", got)
	}
	waitStatus(t, s, first, store.ScanRunning)
	select {
	case id := <-g.started:
		t.Fatalf("%s started while another scan was running", id)
	case <-time.After(50 * time.Millisecond):
	}
	if r := waitStatus(t, s, second, store.ScanQueued); !r.StartedAt.IsZero() {
		t.Fatal("queued scan has a start time")
	}
	g.release <- struct{}{}
	waitStatus(t, s, first, store.ScanCompleted)
	if got := waitStarted(t, g); got != second {
		t.Fatalf("started %s, want the second scan", got)
	}
	g.release <- struct{}{}
	r := waitStatus(t, s, second, store.ScanCompleted)
	var events []orchestrator.Event
	if err := json.Unmarshal(r.Events, &events); err != nil || len(events) != 2 {
		t.Fatalf("events = %s, %v", r.Events, err)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(r.Result, &result); err != nil || string(result["id"]) != `"`+second+`"` {
		t.Fatalf("result = %s", r.Result)
	}
}

func TestQueueFull(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc, err := New(Options{Store: s, Execute: g.execute, QueueSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	target := project(t)
	submit(t, svc, target)
	waitStarted(t, g)
	submit(t, svc, target)
	if _, err := svc.Submit(context.Background(), createRequest{Target: target, Authorized: true}); !errors.Is(err, errQueueFull) {
		t.Fatalf("third scan: %v, want queue full", err)
	}
}

func TestCancel(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	target := project(t)
	running, queued := submit(t, svc, target), submit(t, svc, target)
	waitStarted(t, g)

	if err := svc.Cancel(context.Background(), queued); err != nil {
		t.Fatal(err)
	}
	// A queued scan fails at once, without waiting for the running one.
	if r := waitStatus(t, s, queued, store.ScanFailed); r.Error != "cancelled" {
		t.Fatalf("queued scan error = %q", r.Error)
	}
	if err := svc.Cancel(context.Background(), running); err != nil {
		t.Fatal(err)
	}
	if r := waitStatus(t, s, running, store.ScanFailed); r.Error != "cancelled" || r.FinishedAt.IsZero() {
		t.Fatalf("running scan = %+v", r)
	}
	select {
	case id := <-g.started:
		t.Fatalf("cancelled scan %s started", id)
	case <-time.After(50 * time.Millisecond):
	}
	if err := svc.Cancel(context.Background(), running); !errors.Is(err, errFinished) {
		t.Fatalf("cancel finished scan: %v", err)
	}
	if err := svc.Cancel(context.Background(), strings.Repeat("0", 32)); !errors.Is(err, errNotFound) {
		t.Fatalf("cancel unknown scan: %v", err)
	}
}

func TestPanicFailsOnlyThatScan(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	calls := 0
	svc := newService(t, s, func(ctx context.Context, scan *orchestrator.Scan, _ models.Model, _ orchestrator.Sink) error {
		calls++
		if calls == 1 {
			panic("boom at " + scan.Target)
		}
		return nil
	})
	target := project(t)
	crashed := submit(t, svc, target)
	if r := waitStatus(t, s, crashed, store.ScanFailed); r.Error != "internal error" {
		t.Fatalf("error = %q", r.Error)
	}
	waitStatus(t, s, submit(t, svc, target), store.ScanCompleted)
}

func TestFailureMessageHidesTarget(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	svc := newService(t, s, func(ctx context.Context, scan *orchestrator.Scan, _ models.Model, _ orchestrator.Sink) error {
		return errors.New("read manifest " + scan.Target + "/go.mod: denied")
	})
	target := project(t)
	r := waitStatus(t, s, submit(t, svc, target), store.ScanFailed)
	if strings.Contains(r.Error, target) || !strings.Contains(r.Error, "TARGET") {
		t.Fatalf("error = %q", r.Error)
	}
}

func TestCloseCancelsEverything(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc, err := New(Options{Store: s, Execute: g.execute})
	if err != nil {
		t.Fatal(err)
	}
	target := project(t)
	running, queued := submit(t, svc, target), submit(t, svc, target)
	waitStarted(t, g)
	svc.Close()
	svc.Close()
	for _, id := range []string{running, queued} {
		if r := waitStatus(t, s, id, store.ScanFailed); r.Error == "" {
			t.Fatalf("%s has no error", id)
		}
	}
	if _, err := svc.Submit(context.Background(), createRequest{Target: target, Authorized: true}); !errors.Is(err, errClosed) {
		t.Fatalf("submit after close: %v", err)
	}
}

func TestRestartFailsInterruptedScans(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pim.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g := newGate()
	svc, err := New(Options{Store: s, Execute: g.execute})
	if err != nil {
		t.Fatal(err)
	}
	target := project(t)
	id := submit(t, svc, target)
	waitStarted(t, g)
	waitStatus(t, s, id, store.ScanRunning)
	// Simulate a crash: the process dies without Close.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	newService(t, reopened, newGate().execute)
	if r := waitStatus(t, reopened, id, store.ScanFailed); r.Error != interruptedReason {
		t.Fatalf("error = %q", r.Error)
	}
	close(g.release)
	svc.Close()
}

func TestSubmitValidation(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	svc := newService(t, s, newGate().execute)
	target := project(t)
	for name, tt := range map[string]struct {
		req  createRequest
		want error
	}{
		"not authorized": {createRequest{Target: target}, errNotAuthorized},
		"unknown ai":     {createRequest{Target: target, Authorized: true, AI: "cloud"}, errBadAI},
		"no models":      {createRequest{Target: target, Authorized: true, AI: "config"}, errNoModels},
		"long scope":     {createRequest{Target: target, Authorized: true, Scope: strings.Repeat("x", maxScopeLen+1)}, errScopeTooLong},
	} {
		if _, err := svc.Submit(context.Background(), tt.req); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}

	models := filepath.Join(t.TempDir(), "models.json")
	if err := os.WriteFile(models, []byte(`{"models":{"local":{"provider":"ollama","model":"m","base_url":"http://127.0.0.1:1"}},"agents":{"default":["local"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	withModels, err := New(Options{Store: s, Execute: newGate().execute, ModelsPath: models})
	if err != nil {
		t.Fatal(err)
	}
	defer withModels.Close()
	id, err := withModels.Submit(context.Background(), createRequest{Target: filepath.Join(target, "go.mod"), Authorized: true, AI: "config"})
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := s.Scan(context.Background(), id)
	if err != nil || r.AIMode != "local" || r.AIProvider != "Ollama" || r.Scope == "" {
		t.Fatalf("scan = %+v, %v", r, err)
	}
	p, ok, err := s.Project(context.Background(), r.ProjectID)
	if err != nil || !ok || p.Name != filepath.Base(target) {
		t.Fatalf("project for a manifest target = %+v, %v", p, err)
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"models":{"key":"secret-value"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	withBad, err := New(Options{Store: s, Execute: newGate().execute, ModelsPath: bad})
	if err != nil {
		t.Fatal(err)
	}
	defer withBad.Close()
	if _, err := withBad.Submit(context.Background(), createRequest{Target: target, Authorized: true, AI: "config"}); !errors.Is(err, errBadModels) {
		t.Fatalf("bad models: %v", err)
	}
}

func TestLiveEventStream(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	server := httptest.NewServer(svc.Handler())
	defer server.Close()
	id := submit(t, svc, project(t))
	waitStarted(t, g)

	resp, err := server.Client().Get(server.URL + "/api/scans/" + id + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	next := func() string {
		t.Helper()
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "data: ") {
				return strings.TrimPrefix(lines.Text(), "data: ")
			}
		}
		t.Fatalf("stream closed: %v", lines.Err())
		return ""
	}
	// The event emitted before connecting is replayed...
	if data := next(); !strings.Contains(data, `"kind":"started"`) {
		t.Fatalf("first event = %s", data)
	}
	// ...and the stream then waits for the scan to go on.
	g.release <- struct{}{}
	if data := next(); !strings.Contains(data, `"kind":"finished"`) {
		t.Fatalf("second event = %s", data)
	}
	if data := next(); data != `{"status":"completed"}` {
		t.Fatalf("end = %s", data)
	}
}

func TestHubDropsEventsPastLimit(t *testing.T) {
	h := newHub()
	for range maxEvents + 5 {
		h.Emit(orchestrator.Event{})
	}
	h.close()
	h.Emit(orchestrator.Event{})
	events, done, _ := h.since(0)
	if len(events) != maxEvents || !done {
		t.Fatalf("events = %d, done = %v", len(events), done)
	}
}

func TestResultAndReportNeedCompletedScan(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	id := submit(t, svc, project(t))
	waitStarted(t, g)
	for _, path := range []string{"/result", "/report"} {
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scans/"+id+path, nil))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/scans/"+id, nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("delete = %d", rec.Code)
	}
	waitStatus(t, s, id, store.ScanFailed)
}

func TestStoredScanRoundTrip(t *testing.T) {
	scan := &orchestrator.Scan{ID: "s", Target: "/t", Scope: "x", StartedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Structure: &graph.StructureGraph{}, Attack: &graph.AttackGraph{}, Findings: &findings.Set{}}
	for _, n := range []graph.Node{{ID: "component:npm:a", Kind: graph.Component, Label: "a"}, {ID: "dependency:npm:b@1", Kind: graph.Dependency, Label: "b"}} {
		if err := scan.Structure.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := scan.Structure.AddEdge(graph.Edge{From: "component:npm:a", To: "dependency:npm:b@1", Kind: graph.DependsOn}); err != nil {
		t.Fatal(err)
	}
	if err := scan.Findings.Add(findings.Finding{ComponentID: "dependency:npm:b@1", VulnID: "V", Severity: findings.High, Status: findings.Candidate, Agent: "osint",
		Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "OSV", Detail: "V"}}}); err != nil {
		t.Fatal(err)
	}
	if err := scan.Findings.AddGap(findings.Gap{ComponentID: "dependency:npm:c@1", Agent: "osint", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := decodeStored(want)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := stored.scan()
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("round trip:\n got %s\nwant %s", got, want)
	}
	if _, err := decodeStored([]byte(`{`)); err == nil {
		t.Fatal("decoded invalid JSON")
	}
}

type recordingTransport struct{ seen chan string }

func (rt recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.seen <- r.URL.Host + "|" + r.Header.Get("Authorization")
	body := `{"choices":[{"message":{"content":"OK"}}]}`
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// The scan's model reads its key through Options.Getenv, as "pim serve"
// wires it to the encrypted store, and not from the environment.
func TestScanModelReadsKeysThroughGetenv(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "env-openai")
	rt := recordingTransport{seen: make(chan string, 1)}
	previous := http.DefaultTransport
	http.DefaultTransport = rt
	t.Cleanup(func() { http.DefaultTransport = previous })

	cfg := filepath.Join(t.TempDir(), "models.json")
	if err := os.WriteFile(cfg, []byte(`{"models":{"x":{"provider":"openai","model":"m","key_env":"OPENAI_API_KEY"}},"agents":{"default":["x"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := make(chan models.Model, 1)
	execute := func(ctx context.Context, scan *orchestrator.Scan, model models.Model, sink orchestrator.Sink) error {
		got <- model
		return nil
	}
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	svc, err := New(Options{Store: s, Execute: execute, ModelsPath: cfg, Getenv: func(name string) string {
		if name == "OPENAI_API_KEY" {
			return "sk-from-store"
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if _, err := svc.Submit(context.Background(), createRequest{Target: project(t), Authorized: true, AI: "config"}); err != nil {
		t.Fatal(err)
	}
	var model models.Model
	select {
	case model = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("scan did not run")
	}
	if _, err := model.Complete(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	if sent := <-rt.seen; sent != "api.openai.com|Bearer sk-from-store" {
		t.Fatalf("sent %q", sent)
	}
}

func TestQueuedTargetIsRevalidated(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	first := submit(t, svc, project(t))
	waitStarted(t, g)
	target := project(t)
	second := submit(t, svc, target)
	if err := os.Remove(filepath.Join(target, "go.mod")); err != nil {
		t.Fatal(err)
	}
	g.release <- struct{}{}
	waitStatus(t, s, first, store.ScanCompleted)
	waitStatus(t, s, second, store.ScanFailed)
	select {
	case id := <-g.started:
		t.Fatalf("invalid target reached pipeline: %s", id)
	default:
	}
}

func TestQueuedTargetChangedToJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions require Windows")
	}
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	g := newGate()
	svc := newService(t, s, g.execute)
	first := submit(t, svc, project(t))
	waitStarted(t, g)
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "go.mod"), []byte("module example.com/victim\n"), 0600); err != nil {
		t.Fatal(err)
	}
	second := submit(t, svc, victim)
	if err := os.Rename(victim, filepath.Join(base, "old")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", victim, project(t)).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(victim) })
	g.release <- struct{}{}
	waitStatus(t, s, first, store.ScanCompleted)
	if r := waitStatus(t, s, second, store.ScanFailed); r.Error != "target path changed" {
		t.Fatalf("error = %q", r.Error)
	}
	select {
	case id := <-g.started:
		t.Fatalf("changed target reached pipeline: %s", id)
	default:
	}
}
