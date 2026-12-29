// Package runner joins the pieces of PoM: it asks for the permission, prepares
// the disposable copy, has the client send the two requests of a reviewed check
// and saves what they prove.
//
// Each step that fails prevents the following ones. A run that proves nothing is
// Inconclusive, with one of the reasons below or of those in checks. A run that
// the operator stops has no result, and neither has one that could not be
// prepared: its error says nothing about the finding.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/pom/client"
	"github.com/Miguel7293/PiM/internal/pom/sandbox"
	"github.com/Miguel7293/PiM/internal/store"
)

// Reasons of an inconclusive result. They are stable codes. With the first
// three nothing was executed.
const (
	// The package.json could not be read, or is of another package.
	ReasonVersionUnreadable = "version_unreadable"
	// The copy does not have the version of the finding.
	ReasonVersionMismatch = "version_mismatch"
	// The check was not reviewed for the version of the copy.
	ReasonVersionNotReviewed = "version_not_reviewed"
	// The copy did not start, or ended before answering.
	ReasonCopyNotRunning = "copy_not_running"
	// The copy ended because it used all its memory.
	ReasonCopyOutOfMemory = "copy_out_of_memory"
	// The copy is running, but its port accepted no connection in time.
	ReasonCopyNotReady = "copy_not_ready"
	// The client did not work.
	ReasonClientFailed = "client_failed"
	// The output of the client is not a valid report.
	ReasonClientReportInvalid = "client_report_invalid"
	// The time of the run was over.
	ReasonTimeLimit = "time_limit"
)

const (
	runTime  = 5 * time.Minute
	saveTime = 30 * time.Second
)

var (
	// ErrNoCheck means that the catalog has no check for the finding.
	ErrNoCheck = errors.New("there is no reviewed check for this finding")
	// ErrStopped means that the operator stopped the run, which has no result.
	ErrStopped = errors.New("the run was stopped")
	// ErrUnknownRun means that there is no such run, or that it has finished.
	ErrUnknownRun = errors.New("the run does not exist or has finished")
	// ErrManifest means that the manifest is not the one of the package.
	ErrManifest = errors.New("the manifest must be the absolute path of node_modules/PACKAGE/package.json")
)

// PortError means that the port of the copy is not clear.
type PortError struct{ Declared []int }

func (e *PortError) Error() string {
	return fmt.Sprintf("the port is not one that the image declares, or there is more than one to choose from: %v", e.Declared)
}

// ImageError means that an image cannot be used.
type ImageError struct {
	Client bool
	Err    error
}

func (e *ImageError) Error() string { return "image: " + e.Err.Error() }
func (e *ImageError) Unwrap() error { return e.Err }

// CleanupError means that something of the run may still exist.
type CleanupError struct {
	Run string
	Err error
}

func (e *CleanupError) Error() string { return "clean up run " + e.Run + ": " + e.Err.Error() }
func (e *CleanupError) Unwrap() error { return e.Err }

// Request is what the operator asks for.
type Request struct {
	ProjectID string
	Actor     string
	// Image is the local ID of the image, which must be the authorized one.
	Image     string
	FindingID string
	Route     string
	// Manifest is the path in the image of the package.json of the package.
	Manifest string
	// ClientImage is the local ID of a PiM image. Empty means the official image
	// of Version.
	ClientImage string
	Version     string
	// Port is needed when the image does not declare exactly one.
	Port int
	// OnRun receives the identifier of the run before anything is created.
	OnRun func(id string)
}

// Outcome is what happened. Validation is nil when there is no result.
type Outcome struct {
	Validation *findings.Validation
	// Kept is the confirmed result that stays saved instead of Validation,
	// which is then only in the log.
	Kept *findings.Validation
	// Warnings are containers that were left alone because of doubts.
	Warnings []string
}

// engine and run are what is used of the sandbox. Tests replace them.
type engine interface {
	CleanStale(ctx context.Context) (sandbox.Leftovers, error)
	Image(ctx context.Context, id string) (image, error)
	OfficialImage(ctx context.Context, version string) (image, error)
	NewRun(ctx context.Context, limit time.Duration) (run, error)
	Runs() ([]string, error)
	StopRun(ctx context.Context, id string) error
}

type run interface {
	ID() string
	Prepare(sandbox.Spec) error
	InstalledVersion(name, manifest string) (string, error)
	Execute() ([]byte, error)
	CopyState() (sandbox.CopyState, error)
	Err() error
	Stop() error
}

type image struct {
	sandbox.Image
	id    string
	ports []int
}

type dockerEngine struct{ *sandbox.Engine }

func (e dockerEngine) Image(ctx context.Context, id string) (image, error) {
	return describe(e.Engine.Image(ctx, id))
}

func (e dockerEngine) OfficialImage(ctx context.Context, version string) (image, error) {
	return describe(e.Engine.OfficialImage(ctx, version))
}

func (e dockerEngine) NewRun(ctx context.Context, limit time.Duration) (run, error) {
	return e.Engine.NewRun(ctx, limit)
}

func describe(i sandbox.Image, err error) (image, error) {
	return image{i, i.ID(), i.TCPPorts()}, err
}

// Runner runs checks of one catalog.
type Runner struct {
	store   *store.SQLiteStore
	auth    *authz.Authorizer
	catalog *checks.Catalog
	now     func() time.Time
	open    func(context.Context) (engine, error)
}

// New returns a Runner. dir is the PoM folder of PiM's data directory. The engine
// is not opened until it is needed.
func New(s *store.SQLiteStore, catalog *checks.Catalog, dir string) *Runner {
	return &Runner{store: s, auth: authz.New(s, nil), catalog: catalog, now: time.Now, open: func(ctx context.Context) (engine, error) {
		e, err := sandbox.Open(ctx, dir)
		if err != nil {
			return nil, err
		}
		return dockerEngine{e}, nil
	}}
}

// Run does the whole check of one finding. The outcome can have a result
// together with an error, when it could not be saved or cleaned up.
func (r *Runner) Run(ctx context.Context, req Request) (Outcome, error) {
	var out Outcome
	wanted := authz.CheckRequest{ProjectID: req.ProjectID, ImageDigest: req.Image, FindingID: req.FindingID, Route: req.Route}
	if err := authz.ValidateRun(req.Actor, wanted); err != nil {
		return out, err
	}
	if sandbox.CheckManifestPath(req.Manifest) != nil {
		return out, ErrManifest
	}
	if req.Port < 0 || req.Port > 65535 {
		return out, &PortError{}
	}
	scanID, finding, err := r.finding(ctx, req.ProjectID, req.FindingID)
	if err != nil {
		return out, err
	}
	entry, ok := r.lookup(finding)
	if !ok {
		return out, ErrNoCheck
	}
	if !strings.HasSuffix(req.Manifest, "/node_modules/"+finding.Package+"/package.json") {
		return out, ErrManifest
	}

	grant, err := r.auth.Check(ctx, wanted)
	if err != nil {
		return out, err
	}

	e, err := r.open(ctx)
	if err != nil {
		return out, fmt.Errorf("open the engine: %w", err)
	}
	leftovers, err := e.CleanStale(ctx)
	out.Warnings = leftovers.Warnings
	for _, id := range leftovers.Removed {
		if err := r.logStopped(ctx, req.Actor, id); err != nil {
			return out, err
		}
	}
	if err != nil {
		return out, fmt.Errorf("clean previous runs: %w", err)
	}
	app, err := e.Image(ctx, req.Image)
	if err == nil && app.id != req.Image {
		err = errors.New("it is not the authorized one")
	}
	if err != nil {
		return out, &ImageError{Err: err}
	}
	var own image
	if req.ClientImage != "" {
		own, err = e.Image(ctx, req.ClientImage)
	} else {
		own, err = e.OfficialImage(ctx, strings.TrimPrefix(req.Version, "v"))
	}
	if err != nil {
		return out, &ImageError{Client: true, Err: err}
	}
	port, err := choosePort(app.ports, req.Port)
	if err != nil {
		return out, err
	}
	markers, err := checks.NewMarkers()
	if err != nil {
		return out, err
	}
	args, err := client.Plan{Port: port, Route: req.Route, Markers: markers, Control: entry.Control.Request, Check: entry.Check.Request}.Args()
	if err != nil {
		return out, err
	}

	current, err := e.NewRun(ctx, runTime)
	if err != nil {
		return out, fmt.Errorf("create the run: %w", err)
	}
	defer current.Stop() // Only for a panic: the error is reported below.
	if req.OnRun != nil {
		req.OnRun(current.ID())
	}
	a := attempt{r, current, req, wanted, finding, entry, markers, grant.AuthorizedBy}
	v, err := a.try(ctx, sandbox.Spec{Copy: app.Image, Client: own.Image, ClientArgs: args, ClientTime: client.MaxTime})
	// Before saving, so that nothing of the copy waits for the database.
	var cleanup error
	if stopErr := current.Stop(); stopErr != nil {
		cleanup = &CleanupError{current.ID(), stopErr}
	}

	// What happened is written down even if the operator cancels now.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTime)
	defer cancel()
	if errors.Is(err, ErrStopped) {
		return out, errors.Join(ErrStopped, r.auth.Stopped(ctx, req.Actor, req.ProjectID, current.ID()), cleanup)
	}
	if err != nil {
		return out, errors.Join(err, cleanup)
	}
	out.Validation = &v
	// The log goes first: a report never shows a result that is not in it.
	if err := r.auth.Finished(ctx, req.Actor, req.ProjectID, finding.ID, current.ID(), v); err != nil {
		return out, errors.Join(err, cleanup)
	}
	out.Kept, err = r.store.SaveValidation(ctx, scanID, finding.ID, v)
	return out, errors.Join(err, cleanup)
}

// finding looks only at the latest completed scan, like the authorization.
func (r *Runner) finding(ctx context.Context, projectID, id string) (scanID string, found findings.Finding, err error) {
	records, err := r.store.Scans(ctx, store.ScanQuery{ProjectID: projectID, Status: store.ScanCompleted, Limit: 1, WithResult: true})
	if err != nil {
		return "", found, err
	}
	if len(records) == 0 {
		return "", found, &authz.DeniedError{Reason: authz.NoScan}
	}
	var result struct {
		Findings struct {
			Findings []findings.Finding `json:"findings"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(records[0].Result, &result); err != nil {
		return "", found, &authz.DeniedError{Reason: authz.ScanUnreadable, Err: err}
	}
	all := result.Findings.Findings
	i := slices.IndexFunc(all, func(f findings.Finding) bool { return f.ID == id })
	if i < 0 {
		return "", found, &authz.DeniedError{Reason: authz.FindingNotInScan}
	}
	return records[0].ID, all[i], nil
}

func (r *Runner) lookup(f findings.Finding) (checks.Entry, bool) {
	for _, id := range append([]string{f.VulnID}, f.Aliases...) {
		if e, ok := r.catalog.Lookup(f.Ecosystem, f.Package, id); ok {
			return e, true
		}
	}
	return checks.Entry{}, false
}

// choosePort trusts the image over the operator when it declares any port.
func choosePort(declared []int, asked int) (int, error) {
	switch {
	case asked == 0 && len(declared) == 1:
		return declared[0], nil
	case asked == 0, len(declared) > 0 && !slices.Contains(declared, asked):
		return 0, &PortError{declared}
	}
	return asked, nil
}

type attempt struct {
	*Runner
	run    run
	req    Request
	wanted authz.CheckRequest

	finding findings.Finding
	entry   checks.Entry
	markers checks.Markers
	// authorizedBy is who gave the permission that was checked last.
	authorizedBy string
}

// try goes from the preparation to the decision. Its error is ErrStopped, or the
// reason why nothing was executed. Whoever calls it must stop the run.
func (a attempt) try(ctx context.Context, spec sandbox.Spec) (findings.Validation, error) {
	if err := a.run.Prepare(spec); err != nil {
		if v, ended, err := a.interrupted(err); ended {
			return v, err
		}
		return findings.Validation{}, fmt.Errorf("prepare the run: %w", err)
	}
	version, err := a.run.InstalledVersion(a.finding.Package, a.req.Manifest)
	if v, ended, err := a.interrupted(a.run.Err()); ended {
		return v, err
	}
	switch {
	case err != nil:
		return a.inconclusive(ReasonVersionUnreadable), nil
	case version != a.finding.Version:
		return a.inconclusive(ReasonVersionMismatch), nil
	case !a.entry.AppliesTo(version):
		return a.inconclusive(ReasonVersionNotReviewed), nil
	}

	grant, err := a.auth.Start(ctx, a.req.Actor, a.wanted, a.run.ID(), a.entry.ID)
	if err != nil {
		if ctx.Err() != nil {
			return findings.Validation{}, ErrStopped
		}
		return findings.Validation{}, err
	}
	a.authorizedBy = grant.AuthorizedBy
	return a.execute()
}

func (a attempt) execute() (findings.Validation, error) {
	raw, err := a.run.Execute()
	if err == nil {
		// A stop that arrived with the last byte is still a stop.
		err = a.run.Err()
	}
	if v, ended, err := a.interrupted(err); ended {
		return v, err
	}
	if err != nil {
		return a.inconclusive(a.copyReason(ReasonClientFailed)), nil
	}
	report, err := client.ParseReport(raw)
	if err != nil {
		return a.inconclusive(ReasonClientReportInvalid), nil
	}
	if !report.Ready {
		return a.inconclusive(a.copyReason(ReasonCopyNotReady)), nil
	}
	return a.complete(checks.Decide(a.entry, a.markers, report.Control, report.Check)), nil
}

// interrupted tells a run that ended early from any other failure.
func (a attempt) interrupted(err error) (v findings.Validation, ended bool, _ error) {
	switch {
	case errors.Is(err, sandbox.ErrStopped), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return v, true, ErrStopped
	case errors.Is(err, sandbox.ErrTimeLimit), errors.Is(err, sandbox.ErrClientTimeLimit):
		return a.inconclusive(ReasonTimeLimit), true, nil
	}
	return v, false, nil
}

// copyReason blames the copy if it is not running, and otherwise returns other.
func (a attempt) copyReason(other string) string {
	state, err := a.run.CopyState()
	switch {
	case err != nil || state.Running:
		return other
	case state.OutOfMemory:
		return ReasonCopyOutOfMemory
	}
	return ReasonCopyNotRunning
}

func (a attempt) inconclusive(reason string) findings.Validation {
	return a.complete(findings.Validation{Result: findings.Inconclusive, Reason: reason, Check: a.entry.ID})
}

func (a attempt) complete(v findings.Validation) findings.Validation {
	at := a.now().UTC().Round(0)
	v.ImageDigest, v.AuthorizedBy, v.At = a.req.Image, a.authorizedBy, &at
	return v
}

// Stop stops one run, of this or another PiM, or all of them if id is empty. It
// returns the ones that were stopped.
func (r *Runner) Stop(ctx context.Context, actor, id string) ([]string, error) {
	e, err := r.open(ctx)
	if err != nil {
		return nil, fmt.Errorf("open the engine: %w", err)
	}
	ids, err := e.Runs()
	if err != nil {
		return nil, err
	}
	if id != "" {
		if !slices.Contains(ids, id) {
			return nil, ErrUnknownRun
		}
		ids = []string{id}
	}
	var stopped []string
	var errs []error
	for _, id := range ids {
		if err := e.StopRun(ctx, id); err != nil {
			errs = append(errs, &CleanupError{id, err})
			continue
		}
		stopped = append(stopped, id)
		errs = append(errs, r.logStopped(ctx, actor, id))
	}
	return stopped, errors.Join(errs...)
}

// logStopped does nothing for a run without a start in the log: it executed
// nothing, and if its PiM is alive it logs the stop itself.
func (r *Runner) logStopped(ctx context.Context, actor, id string) error {
	project, ok, err := r.auth.RunProject(ctx, id)
	if err != nil || !ok {
		return err
	}
	return r.auth.Stopped(ctx, actor, project, id)
}
