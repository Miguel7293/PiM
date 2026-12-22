package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

const (
	// MaxRunTime is the longest time that a run may last.
	MaxRunTime = 15 * time.Minute

	copyMemory      = 768 << 20
	clientMemory    = 128 << 20
	maxClientOutput = 1 << 20
)

var (
	// ErrTimeLimit means that the time of the run is over.
	ErrTimeLimit = errors.New("the time limit of the run was reached")
	// ErrClientTimeLimit means that the client exited at its own deadline.
	ErrClientTimeLimit = errors.New("the client reached its time limit")
	// ErrStopped means that the run was stopped.
	ErrStopped = errors.New("the run was stopped")
)

// Run owns the containers of one execution. Its caller must always call Stop.
//
//	run, err := engine.NewRun(ctx, limit)
//	defer run.Stop()
//	run.Prepare(spec)            // both containers created and verified
//	run.InstalledVersion(...)    // optional, before anything starts
//	run.Execute()                // starts the copy and then the client
type Run struct {
	engine *Engine
	id     string
	lock   *os.File

	// ctx ends with the caller's context, the time limit or Stop. It is kept
	// here because it is the lifetime of the run, not of one call.
	ctx       context.Context
	cancel    context.CancelCauseFunc
	stopTimer context.CancelFunc

	// mu protects the fields below and is held while containers are created, so
	// Stop never misses one that is on its way.
	mu           sync.Mutex
	copyID       string
	clientID     string
	prepared     bool
	started      bool
	done         bool
	unsettled    time.Time
	watchStopped func() bool
}

// Spec describes both containers.
type Spec struct {
	// Copy is the application. It keeps its own program and arguments.
	Copy       Image
	CopyLimits Limits
	// Client is the official PiM image, run as "/pim pom-client".
	Client       Image
	ClientLimits Limits
	ClientArgs   []string
	// ClientTime is how long the client may live once it starts.
	ClientTime time.Duration
}

// NewRun registers a run. When ctx is cancelled or limit is over, its containers
// are destroyed even if the caller is busy.
func (e *Engine) NewRun(ctx context.Context, limit time.Duration) (*Run, error) {
	if limit <= 0 || limit > MaxRunTime {
		return nil, fmt.Errorf("the time limit must be between 0 and %s", MaxRunTime)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, lock, err := e.state.create(e.endpoint)
	if err != nil {
		return nil, err
	}
	r := &Run{engine: e, id: id, lock: lock}
	timed, stopTimer := context.WithTimeoutCause(ctx, limit, ErrTimeLimit)
	r.stopTimer = stopTimer
	r.ctx, r.cancel = context.WithCancelCause(timed)
	r.mu.Lock()
	defer r.mu.Unlock()
	// An error here is not lost: the caller's own Stop tries again.
	r.watchStopped = context.AfterFunc(r.ctx, func() { _ = r.Stop() })
	return r, nil
}

// ID identifies the run for Engine.StopRun and for the operator.
func (r *Run) ID() string { return r.id }

// Err reports why the run must not continue: the end of the caller's context, a
// time limit, or a stop, also when another PiM asked for it. After Stop it is
// never nil.
func (r *Run) Err() error { return r.alive() }

// alive reports why the run must not continue, if there is a reason.
func (r *Run) alive() error {
	if r.ctx.Err() != nil {
		return context.Cause(r.ctx)
	}
	if r.engine.state.stopRequested(r.id) {
		return ErrStopped
	}
	return nil
}

// Prepare creates both containers and verifies the real configuration of each
// one. Nothing is started. On any error the run is stopped.
func (r *Run) Prepare(s Spec) error {
	if err := r.prepare(s); err != nil {
		// Before Stop, which is a reason by itself.
		return errors.Join(r.explain(err), r.Stop())
	}
	return nil
}

func (r *Run) prepare(s Spec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prepared {
		return errors.New("the run is already prepared")
	}
	r.prepared = true
	if s.Copy.id == "" || s.Client.id == "" {
		return errors.New("the run needs the images of the copy and the client")
	}
	if s.ClientTime <= 0 || s.ClientTime > MaxRunTime {
		return fmt.Errorf("the time of the client must be between 0 and %s", MaxRunTime)
	}
	copyLimits, err := s.CopyLimits.withDefaults(copyMemory)
	if err != nil {
		return err
	}
	clientLimits, err := s.ClientLimits.withDefaults(clientMemory)
	if err != nil {
		return err
	}
	app := container{run: r.id, role: roleCopy, network: "none", image: s.Copy, limits: copyLimits}
	client := container{
		run: r.id, role: roleClient, image: s.Client, limits: clientLimits, entrypoint: clientProgram,
		args: append([]string{ClientCommand, limitFlag + s.ClientTime.String()}, s.ClientArgs...),
	}
	if err := errors.Join(app.checkVolumes(), client.checkVolumes()); err != nil {
		return err
	}
	if r.copyID, err = r.create(app); err != nil {
		return err
	}
	client.network = "container:" + r.copyID
	r.clientID, err = r.create(client)
	return err
}

func (r *Run) create(c container) (string, error) {
	if err := r.alive(); err != nil {
		return "", err
	}
	// Not cancelled with the run: interrupting the CLI would leave it unknown
	// whether the engine created the container.
	ctx := context.WithoutCancel(r.ctx)
	out, err := r.engine.docker(ctx, c.createArgs()...)
	if err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() < 0 {
			r.unsettled = time.Now().Add(commandTimeout)
		}
		return "", fmt.Errorf("create the %s: %w", c.role, err)
	}
	id := string(out)
	if n := len(id); n > 0 && id[n-1] == '\n' {
		id = id[:n-1]
	}
	if !anonymousVolume.MatchString(id) {
		return "", fmt.Errorf("create the %s: the engine returned no identifier", c.role)
	}
	raw, err := r.engine.docker(ctx, "inspect", "--type", "container", id)
	if err != nil {
		return "", fmt.Errorf("verify the %s: %w", c.role, err)
	}
	if err := c.verify(raw); err != nil {
		return "", err
	}
	return id, r.alive()
}

// InstalledVersion reads the version of a package from its package.json, given by
// its absolute path in the image: an image can hold several versions of the same
// package. It works on the copy before it starts, so nothing of it has run.
func (r *Run) InstalledVersion(name, manifest string) (string, error) {
	if err := checkManifestPath(manifest); err != nil {
		return "", err
	}
	r.mu.Lock()
	id, ready := r.copyID, r.clientID != "" && !r.started && !r.done
	r.mu.Unlock()
	if !ready {
		return "", errors.New("the version is read after Prepare and before Execute")
	}
	// The margin is for the tar headers and padding.
	archive, err := r.engine.dockerMax(r.ctx, maxManifest+64<<10, "cp", id+":"+manifest, "-")
	if err != nil {
		return "", err
	}
	return readManifest(archive, name)
}

// Execute starts the copy and then the client, waits for the client and returns
// what it printed. The copy keeps running until Stop.
func (r *Run) Execute() ([]byte, error) {
	r.mu.Lock()
	if r.clientID == "" || r.started || r.done {
		r.mu.Unlock()
		return nil, errors.New("the run is not ready to execute")
	}
	r.started = true
	r.mu.Unlock()

	if err := r.alive(); err != nil {
		return nil, err
	}
	if _, err := r.engine.docker(r.ctx, "start", r.copyID); err != nil {
		return nil, fmt.Errorf("start the copy: %w", r.explain(err))
	}
	out, err := r.engine.attach(r.ctx, maxClientOutput, "start", "--attach", r.clientID)
	if err != nil {
		return nil, fmt.Errorf("run the client: %w", r.explain(err))
	}
	return out, nil
}

// explain prefers the reason that ended the run over the error that it caused.
func (r *Run) explain(err error) error {
	if reason := r.alive(); reason != nil {
		return reason
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() == deadlineExit {
		return ErrClientTimeLimit
	}
	return err
}

// CopyState is the state of the copy after Execute.
type CopyState struct {
	Running     bool
	OutOfMemory bool `json:"OOMKilled"`
	ExitCode    int
}

// CopyState tells a copy that is still up from one that ended.
func (r *Run) CopyState() (CopyState, error) {
	r.mu.Lock()
	id := r.copyID
	r.mu.Unlock()
	var state CopyState
	if id == "" {
		return state, errors.New("the run has no copy")
	}
	raw, err := r.engine.docker(r.ctx, "inspect", "--type", "container", "--format", "{{json .State}}", id)
	if err != nil {
		return state, r.explain(err)
	}
	if json.Unmarshal(raw, &state) != nil {
		return state, errors.New("the state of the copy is not readable")
	}
	return state, nil
}

// Stop destroys the containers of the run and confirms that nothing is left. It
// works after the context was cancelled and can be repeated. If it fails, the run
// stays registered: Stop can be called again, and otherwise CleanStale removes
// the remains once this process ends.
func (r *Run) Stop() error {
	r.cancel(ErrStopped)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return nil
	}
	r.watchStopped()
	if _, err := r.engine.destroy(r.ctx, r.id); err != nil {
		return fmt.Errorf("stop run %s: %w", r.id, err)
	}
	if time.Now().Before(r.unsettled) {
		return fmt.Errorf("stop run %s: a container may still appear, because the engine did not confirm its creation", r.id)
	}
	r.stopTimer()
	r.done = true
	return r.engine.state.release(r.id, r.lock)
}
