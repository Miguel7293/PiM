// Package scans runs scans in the background for the local API, persists
// them in the store, streams their progress and serves the dashboard.
package scans

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/store"
)

// Executor runs the analysis of one scan. scan.Target and scan.Findings are
// set; model is nil when the scan uses no AI.
type Executor func(ctx context.Context, scan *orchestrator.Scan, model models.Model, sink orchestrator.Sink) error

// pipeline is an Executor that also takes the options of the scan.
type pipeline func(ctx context.Context, scan *orchestrator.Scan, model models.Model, sink orchestrator.Sink, opts ...scanrun.Option) error

// Options configures a Service. Store is required.
type Options struct {
	Store *store.SQLiteStore
	// ModelsPath is the model configuration used by scans with ai "config";
	// empty rejects those scans.
	ModelsPath string
	// Getenv reads the keys of those models (see scanrun.KeyLookup); nil
	// reads none.
	Getenv func(string) string
	// Workers is how many scans run at once (default 1); the rest wait in a
	// queue of QueueSize (default 32).
	Workers   int
	QueueSize int
	// Execute replaces the pipeline; tests use it. It is not told whether the
	// scan may read the source code. Default: scanrun.Run.
	Execute Executor
	Now     func() time.Time
}

// Service owns the scan queue. Call Close before closing the store.
type Service struct {
	store      *store.SQLiteStore
	modelsPath string
	getenv     func(string) string
	execute    pipeline
	now        func() time.Time

	queue chan *job
	wg    sync.WaitGroup

	mu      sync.Mutex
	jobs    map[string]*job // queued or running
	closing bool
}

type jobState int

const (
	jobQueued jobState = iota
	jobRunning
	jobDone
)

type job struct {
	id      string
	project store.Project
	scan    *orchestrator.Scan
	model   models.Model
	opts    []scanrun.Option
	ctx     context.Context
	cancel  context.CancelFunc
	hub     *hub
	state   jobState // guarded by Service.mu
	started time.Time
}

// Errors returned by Submit and Cancel; the handlers map them to statuses.
var (
	errNotAuthorized = errors.New("authorized must be true: scan only targets you are allowed to assess")
	errBadAI         = errors.New(`ai must be "none" or "config"`)
	errNoModels      = errors.New("no model configuration is set (PIM_MODELS)")
	errBadModels     = errors.New("the model configuration is invalid")
	errScopeTooLong  = errors.New("scope is too long")
	errQueueFull     = errors.New("too many scans waiting; try again later")
	errClosed        = errors.New("the server is shutting down")
	errNotFound      = errors.New("scan not found")
	errFinished      = errors.New("scan already finished")
)

const (
	maxScopeLen = 1000
	// maxEvents bounds the memory and storage of one scan's event log.
	maxEvents = 10000
	// interruptedReason marks scans a previous process left unfinished.
	interruptedReason = "interrupted: the server stopped before the scan finished"
)

// New marks scans left queued or running by a previous process as failed and
// starts the workers.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("scan service: store is required")
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 32
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Service{
		store:      opts.Store,
		modelsPath: opts.ModelsPath,
		getenv:     opts.Getenv,
		now:        func() time.Time { return opts.Now().UTC() },
		queue:      make(chan *job, opts.QueueSize),
		jobs:       map[string]*job{},
	}
	s.execute = func(ctx context.Context, scan *orchestrator.Scan, model models.Model, sink orchestrator.Sink, scanOpts ...scanrun.Option) error {
		if opts.Execute != nil {
			return opts.Execute(ctx, scan, model, sink)
		}
		return scanrun.Run(ctx, scan, opts.Store, model, sink, scanOpts...)
	}
	if _, err := s.store.FailInterrupted(context.Background(), s.now(), interruptedReason); err != nil {
		return nil, fmt.Errorf("scan service: %w", err)
	}
	for range opts.Workers {
		s.wg.Add(1)
		go s.work()
	}
	return s, nil
}

// Close cancels queued and running scans, waits for the workers and closes
// every event stream.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.closing = true
	var queued []*job
	for _, j := range s.jobs {
		j.cancel()
		if j.state == jobQueued {
			j.state = jobDone
			queued = append(queued, j)
		}
	}
	close(s.queue)
	s.mu.Unlock()
	for _, j := range queued {
		s.finish(j, errClosed)
	}
	s.wg.Wait()
}

// ProjectID is the stable short ID of the project at an absolute path.
func ProjectID(path string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(path)))
	return hex.EncodeToString(sum[:6])
}

type createRequest struct {
	Target     string `json:"target"`
	Scope      string `json:"scope"`
	Authorized bool   `json:"authorized"`
	AI         string `json:"ai"`
	// Source is whether to read the source code of the target. Clients that
	// predate it leave it out, which means true.
	Source *bool `json:"source,omitempty"`
}

// Submit validates req, records the scan as queued and enqueues it.
func (s *Service) Submit(ctx context.Context, req createRequest) (string, error) {
	if !req.Authorized {
		return "", errNotAuthorized
	}
	if len(req.Scope) > maxScopeLen {
		return "", errScopeTooLong
	}
	target, err := scanrun.ResolveTarget(req.Target)
	if err != nil {
		return "", err
	}
	var model models.Model
	ai := scanrun.AI{Mode: "none"}
	switch req.AI {
	case "", "none":
	case "config":
		if s.modelsPath == "" {
			return "", errNoModels
		}
		if model, ai, err = scanrun.LoadModel(s.modelsPath, s.getenv); err != nil {
			return "", errBadModels
		}
	default:
		return "", errBadAI
	}
	var opts []scanrun.Option
	if req.Source != nil && !*req.Source {
		opts = append(opts, scanrun.WithoutSource())
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "analisis estatico local de " + target
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate scan ID: %w", err)
	}
	id := hex.EncodeToString(raw)
	now := s.now()
	project := store.Project{ID: ProjectID(target), Path: target, Name: filepath.Base(target), CreatedAt: now}
	if name := filepath.Base(target); name == "go.mod" || name == "package.json" {
		project.Name = filepath.Base(filepath.Dir(target))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return "", errClosed
	}
	if len(s.queue) == cap(s.queue) {
		return "", errQueueFull
	}
	if err := s.store.SaveProject(ctx, project); err != nil {
		return "", err
	}
	record := store.ScanRecord{ID: id, ProjectID: project.ID, Target: target, Scope: scope, AIMode: ai.Mode, AIProvider: ai.Provider, Status: store.ScanQueued, CreatedAt: now}
	if err := s.store.CreateScan(ctx, record); err != nil {
		return "", err
	}
	jobCtx, cancel := context.WithCancel(context.Background())
	j := &job{
		id:      id,
		project: project,
		scan:    &orchestrator.Scan{ID: id, Target: target, Scope: scope, Findings: &findings.Set{}},
		model:   model,
		opts:    opts,
		ctx:     jobCtx,
		cancel:  cancel,
		hub:     newHub(),
	}
	s.jobs[id] = j
	// The capacity check above holds the lock, so this send cannot block.
	s.queue <- j
	return id, nil
}

// Cancel stops a queued or running scan. A queued scan is failed at once; a
// running one fails when its agents notice the cancellation.
func (s *Service) Cancel(ctx context.Context, id string) error {
	s.mu.Lock()
	j, ok := s.jobs[id]
	if !ok {
		s.mu.Unlock()
		record, found, err := s.store.Scan(ctx, id)
		if err != nil {
			return err
		}
		if !found {
			return errNotFound
		}
		if record.Status == store.ScanCompleted || record.Status == store.ScanFailed {
			return errFinished
		}
		// Finishing between the lookups above; nothing left to cancel.
		return nil
	}
	j.cancel()
	queued := j.state == jobQueued
	if queued {
		j.state = jobDone
	}
	s.mu.Unlock()
	if queued {
		s.finish(j, context.Canceled)
	}
	return nil
}

func (s *Service) work() {
	defer s.wg.Done()
	for j := range s.queue {
		s.mu.Lock()
		if j.state != jobQueued {
			s.mu.Unlock()
			continue
		}
		j.state = jobRunning
		j.started = s.now()
		s.mu.Unlock()
		s.run(j)
	}
}

func (s *Service) run(j *job) {
	if err := s.store.StartScan(context.Background(), j.id, j.started); err != nil {
		s.finish(j, err)
		return
	}
	j.scan.StartedAt = j.started
	s.finish(j, s.safeExecute(j))
}

var errPanic = errors.New("internal error")

// safeExecute turns a panic in the pipeline into a failed scan instead of
// taking down the server.
func (s *Service) safeExecute(j *job) (err error) {
	defer func() {
		if recover() != nil {
			err = errPanic
		}
	}()
	if err := j.ctx.Err(); err != nil {
		return err
	}
	target, err := scanrun.ResolveTarget(j.scan.Target)
	if err != nil {
		return err
	}
	if target != j.scan.Target {
		return errors.New("target path changed")
	}
	return s.execute(j.ctx, j.scan, j.model, j.hub, j.opts...)
}

// failureMessage is what clients see about a failed scan: no stack traces,
// and the target path, which errors often quote, is replaced.
func failureMessage(j *job, err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, errPanic):
		return "internal error"
	case errors.Is(err, errClosed):
		return errClosed.Error()
	}
	msg := strings.ReplaceAll(err.Error(), j.scan.Target, "TARGET")
	return strings.ReplaceAll(msg, filepath.ToSlash(j.scan.Target), "TARGET")
}

// finish persists the outcome of j, then closes its event stream and forgets
// it. Persisting first means a reader that misses the job finds it finished.
func (s *Service) finish(j *job, runErr error) {
	if runErr == nil {
		runErr = j.ctx.Err()
	}
	events := j.hub.snapshot()
	eventsJSON, err := json.Marshal(events)
	if err != nil {
		eventsJSON = []byte("[]")
	}
	record := store.ScanRecord{ID: j.id, Status: store.ScanCompleted, FinishedAt: s.now(), Events: eventsJSON}
	if runErr != nil {
		record.Status = store.ScanFailed
		record.Error = failureMessage(j, runErr)
	} else if record.Result, err = json.Marshal(j.scan); err != nil {
		record.Status, record.Error, record.Result = store.ScanFailed, "internal error", nil
	} else {
		record.Summary, _ = json.Marshal(summarize(j.scan.Findings.All(), j.scan.Findings.Gaps(), j.scan.Paths))
		if eco := ecosystems(j.scan.Structure); eco != "" {
			j.project.Ecosystem = eco
			// A failure here only leaves the ecosystem blank on the dashboard.
			_ = s.store.SaveProject(context.Background(), j.project)
		}
	}
	// If this fails the scan stays running in the store until the next
	// restart marks it interrupted; there is no one to report it to.
	_ = s.store.FinishScan(context.Background(), record)
	j.hub.close()
	j.cancel()
	s.mu.Lock()
	delete(s.jobs, j.id)
	s.mu.Unlock()
}

// active returns the hub of a queued or running scan.
func (s *Service) active(id string) (*hub, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return nil, false
	}
	return j.hub, true
}

// Summary is the short result of a completed scan, kept beside it in the store.
type Summary struct {
	Findings int            `json:"findings"`
	Counts   SeverityCounts `json:"counts"`
	KEV      int            `json:"kev"`
	Gaps     int            `json:"gaps"`
	Paths    int            `json:"paths"`
}

func summarize(all []findings.Finding, gaps []findings.Gap, paths []graph.AttackPath) Summary {
	sum := Summary{Findings: len(all), Counts: countSeverities(all), Gaps: len(gaps), Paths: len(paths)}
	for _, f := range all {
		if f.Score.KEV {
			sum.KEV++
		}
	}
	return sum
}

// ecosystems lists the ecosystems of the scanned components, e.g. "Go, npm".
func ecosystems(g *graph.StructureGraph) string {
	if g == nil {
		return ""
	}
	seen := map[string]bool{}
	var list []string
	for _, n := range g.Nodes() {
		if eco := n.Attrs["ecosystem"]; n.Kind == graph.Component && eco != "" && !seen[eco] {
			seen[eco] = true
			list = append(list, eco)
		}
	}
	return strings.Join(list, ", ")
}

// hub keeps the events of one scan and wakes readers when more arrive.
type hub struct {
	mu      sync.Mutex
	events  []orchestrator.Event
	done    bool
	changed chan struct{}
}

func newHub() *hub { return &hub{changed: make(chan struct{})} }

// Emit implements orchestrator.Sink.
func (h *hub) Emit(e orchestrator.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done || len(h.events) >= maxEvents {
		return
	}
	h.events = append(h.events, e)
	close(h.changed)
	h.changed = make(chan struct{})
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.done {
		h.done = true
		close(h.changed)
	}
}

// since returns the events after the first n, whether the stream is over,
// and a channel closed on the next change.
func (h *hub) since(n int) ([]orchestrator.Event, bool, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var next []orchestrator.Event
	if n < len(h.events) {
		next = append(next, h.events[n:]...)
	}
	return next, h.done, h.changed
}

func (h *hub) snapshot() []orchestrator.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]orchestrator.Event{}, h.events...)
}
