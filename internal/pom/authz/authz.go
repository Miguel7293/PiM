// Package authz holds the permissions PoM requires before running anything,
// and the log of what was enabled, authorized, refused and run. It runs nothing
// itself: no containers and no network requests.
//
// The log is the only source of truth: permissions are derived from it each
// time. Every entry carries the hash of the previous one and the store keeps
// the last hash apart, so changed, removed or cut entries are detected, and
// Check then denies everything. This makes it possible to detect changes, not
// to prevent them by whoever controls the machine: the hashes use no secret,
// so someone who can write the database can rebuild the whole log, or cut it
// together with its recorded end, without leaving a trace. Comparing the last
// hash with a copy kept elsewhere reveals that case.
//
// The authorization given to start a scan is unrelated and never counts here.
package authz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

const (
	// DefaultTTL is how long an authorization lasts unless told otherwise.
	DefaultTTL = 24 * time.Hour
	// MaxTTL is the longest an authorization can last.
	MaxTTL = 7 * 24 * time.Hour
)

// Event is the kind of a log entry.
type Event string

const (
	EventEnabled    Event = "enabled"
	EventDisabled   Event = "disabled"
	EventAuthorized Event = "authorized"
	EventRevoked    Event = "revoked"
	EventRejected   Event = "rejected"
	// EventStarted is written before anything of a run is executed.
	EventStarted Event = "started"
	// EventStopped is a run that was stopped without a result.
	EventStopped Event = "stopped"
	EventResult  Event = "result"
)

// Action is what was being attempted when something was refused.
type Action string

const (
	ActionEnable    Action = "enable"
	ActionDisable   Action = "disable"
	ActionAuthorize Action = "authorize"
	ActionRevoke    Action = "revoke"
	ActionCheck     Action = "check"
	ActionStart     Action = "start"
	ActionStop      Action = "stop"
	ActionResult    Action = "result"
)

// Reason is a stable code for a refusal.
type Reason string

const (
	InvalidProject       Reason = "invalid_project"
	InvalidActor         Reason = "invalid_actor"
	InvalidImage         Reason = "invalid_image"
	InvalidFinding       Reason = "invalid_finding"
	InvalidRoute         Reason = "invalid_route"
	InvalidTTL           Reason = "invalid_ttl"
	InvalidLanguage      Reason = "invalid_language"
	UnknownProject       Reason = "unknown_project"
	NotInteractive       Reason = "not_interactive"
	ConfirmationMismatch Reason = "confirmation_mismatch"
	NoScan               Reason = "no_scan"
	ScanUnreadable       Reason = "scan_unreadable"
	FindingNotInScan     Reason = "finding_not_in_scan"
	FindingNotEligible   Reason = "finding_not_eligible"
	UnknownAuthorization Reason = "unknown_authorization"
	NotEnabled           Reason = "not_enabled"
	NotAuthorized        Reason = "not_authorized"
	ImageMismatch        Reason = "image_mismatch"
	FindingMismatch      Reason = "finding_mismatch"
	RouteMismatch        Reason = "route_mismatch"
	Expired              Reason = "expired"
	ClockBehind          Reason = "clock_behind_log"
	LogBroken            Reason = "log_broken"
	InvalidRun           Reason = "invalid_run"
	InvalidResult        Reason = "invalid_result"
	InternalError        Reason = "internal_error"
)

// ErrDenied is wrapped by every refusal.
var ErrDenied = errors.New("denied")

// DeniedError says why something was refused.
type DeniedError struct {
	Reason Reason
	// Err is the underlying failure, if any, including a failure to log the
	// refusal.
	Err error
}

func (e *DeniedError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("denied: %s: %v", e.Reason, e.Err)
	}
	return fmt.Sprintf("denied: %s", e.Reason)
}

func (e *DeniedError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrDenied, e.Err}
	}
	return []error{ErrDenied}
}

// Authorization allows checking some findings of a project on one image through
// one route, until it expires.
type Authorization struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"-"`
	AuthorizedBy string    `json:"-"`
	IssuedAt     time.Time `json:"-"`
	ImageDigest  string    `json:"image_digest"`
	FindingIDs   []string  `json:"finding_ids"`
	Route        string    `json:"route"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ExpiredAt reports whether the authorization no longer holds at t. It stops
// holding at the exact expiry time.
func (a Authorization) ExpiredAt(t time.Time) bool { return !t.Before(a.ExpiresAt) }

// Authorizer reads and changes PoM permissions.
type Authorizer struct {
	store *store.SQLiteStore
	now   func() time.Time
}

// New returns an Authorizer over s. A nil now means time.Now.
func New(s *store.SQLiteStore, now func() time.Time) *Authorizer {
	if now == nil {
		now = time.Now
	}
	return &Authorizer{store: s, now: now}
}

type enabledData struct {
	Language string `json:"language"`
	TextHash string `json:"text_sha256"`
}

type revokedData struct {
	ID string `json:"id"`
}

// rejectedData never holds a value that failed validation: a refused route
// could be a URL with credentials.
type rejectedData struct {
	Action      Action `json:"action"`
	Reason      Reason `json:"reason"`
	ImageDigest string `json:"image_digest,omitempty"`
	FindingID   string `json:"finding_id,omitempty"`
	Route       string `json:"route,omitempty"`
}

// attempt is one operation, with the fields a refusal may log.
type attempt struct {
	action  Action
	project string
	actor   string
	request CheckRequest
}

func (t attempt) rejection(reason Reason, now time.Time) (*store.PomEntry, error) {
	d := rejectedData{Action: t.action, Reason: reason}
	if validImage(t.request.ImageDigest) {
		d.ImageDigest = t.request.ImageDigest
	}
	if validFindingID(t.request.FindingID) {
		d.FindingID = t.request.FindingID
	}
	if validRoute(t.request.Route) {
		d.Route = t.request.Route
	}
	e, err := entry(EventRejected, now, d)
	if err != nil {
		return nil, err
	}
	if validProjectID(t.project) {
		e.ProjectID = t.project
	}
	if validActor(t.actor) {
		e.Actor = t.actor
	}
	return e, nil
}

func entry(event Event, now time.Time, data any) (*store.PomEntry, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("encode log entry: %w", err)
	}
	return &store.PomEntry{At: now, Event: string(event), Data: string(raw)}, nil
}

// decision is what an operation concludes from the current state: an entry to
// add, a refusal, or neither.
type decision func(s *state, now time.Time) (*store.PomEntry, Reason)

// run takes the decision and logs its outcome in a single transaction. A
// refusal known beforehand is passed in early and only logged.
func (a *Authorizer) run(ctx context.Context, t attempt, early *DeniedError, decide decision) error {
	if a == nil || a.store == nil {
		return &DeniedError{Reason: InternalError, Err: errors.New("no store")}
	}
	denied := early
	err := a.store.UpdatePomLog(ctx, func(log store.PomLog) *store.PomEntry {
		// The time is read here, once the log is locked, so that waiting for
		// another process never looks like a clock that went back.
		now := a.now().UTC().Round(0)
		var e *store.PomEntry
		if denied == nil {
			s, err := replay(log)
			switch {
			case err != nil:
				denied = &DeniedError{Reason: LogBroken, Err: err}
			case now.Before(s.last) && !t.action.always():
				denied = &DeniedError{Reason: ClockBehind}
			default:
				var reason Reason
				if e, reason = decide(s, now); reason != "" {
					denied = &DeniedError{Reason: reason}
				}
			}
		}
		if denied != nil {
			rejected, err := t.rejection(denied.Reason, now)
			if err != nil {
				denied.Err = errors.Join(denied.Err, err)
				return nil
			}
			return rejected
		}
		if e != nil {
			e.ProjectID, e.Actor = t.project, t.actor
		}
		return e
	})
	if denied != nil {
		if err != nil {
			denied.Err = errors.Join(denied.Err, fmt.Errorf("log refusal: %w", err))
		}
		return denied
	}
	if err != nil {
		return &DeniedError{Reason: InternalError, Err: err}
	}
	return nil
}

// always reports whether the action is accepted with a slow clock: withdrawing a
// permission, or writing down what has already happened.
func (a Action) always() bool {
	return a == ActionDisable || a == ActionRevoke || a == ActionStop || a == ActionResult
}

func (t attempt) validate() *DeniedError {
	if !validProjectID(t.project) {
		return &DeniedError{Reason: InvalidProject}
	}
	if !validActor(t.actor) {
		return &DeniedError{Reason: InvalidActor}
	}
	return nil
}

// Reject logs a refusal decided by the caller and returns it as an error.
func (a *Authorizer) Reject(ctx context.Context, projectID, actor string, action Action, reason Reason) error {
	return a.run(ctx, attempt{action: action, project: projectID, actor: actor}, &DeniedError{Reason: reason}, nil)
}

// Enable turns PoM on for a saved project. typed is what the operator wrote
// after reading LegalText(lang), and must be the exact name of the project.
func (a *Authorizer) Enable(ctx context.Context, projectID, actor, typed, lang string) error {
	t := attempt{action: ActionEnable, project: projectID, actor: actor}
	early := t.validate()
	text, ok := LegalText(lang)
	if early == nil && !ok {
		early = &DeniedError{Reason: InvalidLanguage}
	}
	if early == nil {
		project, found, err := a.store.Project(ctx, projectID)
		switch {
		case err != nil:
			early = &DeniedError{Reason: InternalError, Err: err}
		case !found:
			early = &DeniedError{Reason: UnknownProject}
		case project.Name == "" || typed != project.Name:
			early = &DeniedError{Reason: ConfirmationMismatch}
		}
	}
	return a.run(ctx, t, early, func(_ *state, now time.Time) (*store.PomEntry, Reason) {
		return must(entry(EventEnabled, now, enabledData{Language: lang, TextHash: textHash(text)}))
	})
}

// must turns an encoding failure into a refusal.
func must(e *store.PomEntry, err error) (*store.PomEntry, Reason) {
	if err != nil {
		return nil, InternalError
	}
	return e, ""
}

// Disable turns PoM off for a project and voids its authorizations for good:
// enabling it again does not bring them back.
func (a *Authorizer) Disable(ctx context.Context, projectID, actor string) error {
	t := attempt{action: ActionDisable, project: projectID, actor: actor}
	return a.run(ctx, t, t.validate(), func(s *state, now time.Time) (*store.PomEntry, Reason) {
		if !s.enabled[projectID] {
			return nil, NotEnabled
		}
		return must(entry(EventDisabled, now, struct{}{}))
	})
}

// GrantRequest asks to authorize the check of some findings.
type GrantRequest struct {
	ProjectID    string
	AuthorizedBy string
	ImageDigest  string
	FindingIDs   []string
	Route        string
	TTL          time.Duration
}

// Authorize records an authorization. The findings must be npm findings whose
// code or package the project uses, in its latest completed scan.
func (a *Authorizer) Authorize(ctx context.Context, r GrantRequest) (Authorization, error) {
	t := attempt{action: ActionAuthorize, project: r.ProjectID, actor: r.AuthorizedBy, request: CheckRequest{ImageDigest: r.ImageDigest, Route: r.Route}}
	ids := slices.Clone(r.FindingIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	early := t.validate()
	if early == nil {
		if reason := validateGrant(r.ImageDigest, ids, r.Route, r.TTL); reason != "" {
			early = &DeniedError{Reason: reason}
		}
	}
	if early == nil {
		early = a.eligible(ctx, r.ProjectID, ids)
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil && early == nil {
		early = &DeniedError{Reason: InternalError, Err: fmt.Errorf("generate ID: %w", err)}
	}
	var granted Authorization
	err := a.run(ctx, t, early, func(s *state, now time.Time) (*store.PomEntry, Reason) {
		if !s.enabled[r.ProjectID] {
			return nil, NotEnabled
		}
		granted = Authorization{ID: hex.EncodeToString(id), ProjectID: r.ProjectID, AuthorizedBy: r.AuthorizedBy, IssuedAt: now,
			ImageDigest: r.ImageDigest, FindingIDs: ids, Route: r.Route, ExpiresAt: now.Add(r.TTL)}
		return must(entry(EventAuthorized, now, granted))
	})
	if err != nil {
		return Authorization{}, err
	}
	return granted, nil
}

func validateGrant(image string, ids []string, route string, ttl time.Duration) Reason {
	switch {
	case !validImage(image):
		return InvalidImage
	case len(ids) == 0 || slices.ContainsFunc(ids, func(id string) bool { return !validFindingID(id) }):
		return InvalidFinding
	case !validRoute(route):
		return InvalidRoute
	case ttl <= 0 || ttl > MaxTTL:
		return InvalidTTL
	}
	return ""
}

// eligible checks the findings against the latest completed scan only, since an
// older one may list findings that no longer exist.
func (a *Authorizer) eligible(ctx context.Context, projectID string, ids []string) *DeniedError {
	records, err := a.store.Scans(ctx, store.ScanQuery{ProjectID: projectID, Status: store.ScanCompleted, Limit: 1, WithResult: true})
	if err != nil {
		return &DeniedError{Reason: InternalError, Err: err}
	}
	if len(records) == 0 {
		return &DeniedError{Reason: NoScan}
	}
	var result struct {
		Findings struct {
			Findings []findings.Finding `json:"findings"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(records[0].Result, &result); err != nil {
		return &DeniedError{Reason: ScanUnreadable, Err: err}
	}
	byID := map[string]findings.Finding{}
	for _, f := range result.Findings.Findings {
		if _, repeated := byID[f.ID]; repeated {
			return &DeniedError{Reason: ScanUnreadable, Err: errors.New("repeated finding ID")}
		}
		byID[f.ID] = f
	}
	for _, id := range ids {
		f, ok := byID[id]
		if !ok {
			return &DeniedError{Reason: FindingNotInScan}
		}
		if err := f.Validate(); err != nil {
			return &DeniedError{Reason: ScanUnreadable, Err: err}
		}
		if f.Ecosystem != "npm" || f.Usage == nil || (f.Usage.State != findings.FunctionUsed && f.Usage.State != findings.PackageUsed) {
			return &DeniedError{Reason: FindingNotEligible}
		}
	}
	return nil
}

// Revoke voids one authorization of a project.
func (a *Authorizer) Revoke(ctx context.Context, projectID, actor, id string) error {
	t := attempt{action: ActionRevoke, project: projectID, actor: actor}
	return a.run(ctx, t, t.validate(), func(s *state, now time.Time) (*store.PomEntry, Reason) {
		if !slices.ContainsFunc(s.grants[projectID], func(g Authorization) bool { return g.ID == id }) {
			return nil, UnknownAuthorization
		}
		return must(entry(EventRevoked, now, revokedData{ID: id}))
	})
}

// CheckRequest is what is about to run.
type CheckRequest struct {
	ProjectID   string
	ImageDigest string
	FindingID   string
	Route       string
}

func (r CheckRequest) validate() *DeniedError {
	switch {
	case !validProjectID(r.ProjectID):
		return &DeniedError{Reason: InvalidProject}
	case !validImage(r.ImageDigest):
		return &DeniedError{Reason: InvalidImage}
	case !validFindingID(r.FindingID):
		return &DeniedError{Reason: InvalidFinding}
	case !validRoute(r.Route):
		return &DeniedError{Reason: InvalidRoute}
	}
	return nil
}

// Check is the gate before preparing anything. It returns the authorization
// that covers exactly the project, image, finding and route of r, and an error
// wrapping ErrDenied in any other case, including every doubt or failure.
// Refusals are logged. The answer holds only for the moment it is given, so
// Start decides again before anything is executed.
func (a *Authorizer) Check(ctx context.Context, r CheckRequest) (Authorization, error) {
	t := attempt{action: ActionCheck, project: r.ProjectID, request: r}
	var match Authorization
	err := a.run(ctx, t, r.validate(), func(s *state, now time.Time) (*store.PomEntry, Reason) {
		var reason Reason
		match, reason = s.match(r, now)
		return nil, reason
	})
	if err != nil {
		return Authorization{}, err
	}
	return match, nil
}

// Status is the PoM permissions of a project.
type Status struct {
	Enabled bool
	// Authorizations are those not revoked, including expired ones.
	Authorizations []Authorization
	// ClockBehind means the clock is behind the log, so Check denies.
	ClockBehind bool
	Now         time.Time
}

// Status reads the permissions of a project. It fails if the log is broken.
func (a *Authorizer) Status(ctx context.Context, projectID string) (Status, error) {
	log, err := a.store.PomLog(ctx)
	if err != nil {
		return Status{}, err
	}
	s, err := replay(log)
	if err != nil {
		return Status{}, err
	}
	now := a.now().UTC().Round(0)
	return Status{Enabled: s.enabled[projectID], Authorizations: s.grants[projectID], ClockBehind: now.Before(s.last), Now: now}, nil
}

// Log returns every entry. With a broken log it returns the entries along with
// an error wrapping store.ErrPomLogBroken.
func (a *Authorizer) Log(ctx context.Context) (store.PomLog, error) {
	log, err := a.store.PomLog(ctx)
	if err != nil {
		return store.PomLog{}, err
	}
	_, err = replay(log)
	return log, err
}

// state is the permissions that result from reading the log in order.
type state struct {
	enabled map[string]bool
	grants  map[string][]Authorization
	runs    map[string]runState
	// last is the latest time in the log, which may not be that of the last
	// entry: a refusal caused by a slow clock is logged with that clock.
	last time.Time
}

// replay fails on anything it does not understand, so that a doubt about the
// log never leaves a permission standing.
func replay(log store.PomLog) (*state, error) {
	if err := log.Verify(); err != nil {
		return nil, err
	}
	s := &state{enabled: map[string]bool{}, grants: map[string][]Authorization{}, runs: map[string]runState{}}
	for _, e := range log.Entries {
		if err := s.apply(e); err != nil {
			return nil, fmt.Errorf("%w: entry %d: %w", store.ErrPomLogBroken, e.Seq, err)
		}
		if e.At.After(s.last) {
			s.last = e.At
		}
	}
	return s, nil
}

func (s *state) apply(e store.PomEntry) error {
	if e.At.IsZero() {
		return errors.New("no time")
	}
	event := Event(e.Event)
	if event == EventRejected {
		return nil
	}
	if !validProjectID(e.ProjectID) || !validActor(e.Actor) {
		return errors.New("invalid project or actor")
	}
	switch event {
	case EventEnabled:
		s.enabled[e.ProjectID] = true
	case EventDisabled:
		s.enabled[e.ProjectID] = false
		delete(s.grants, e.ProjectID)
	case EventAuthorized:
		var g Authorization
		if err := json.Unmarshal([]byte(e.Data), &g); err != nil {
			return fmt.Errorf("decode authorization: %w", err)
		}
		if g.ID == "" || !s.enabled[e.ProjectID] || validateGrant(g.ImageDigest, g.FindingIDs, g.Route, g.ExpiresAt.Sub(e.At)) != "" {
			return errors.New("invalid authorization")
		}
		g.ProjectID, g.AuthorizedBy, g.IssuedAt = e.ProjectID, e.Actor, e.At
		s.grants[e.ProjectID] = append(s.grants[e.ProjectID], g)
	case EventRevoked:
		var r revokedData
		if err := json.Unmarshal([]byte(e.Data), &r); err != nil {
			return fmt.Errorf("decode revocation: %w", err)
		}
		grants := s.grants[e.ProjectID]
		kept := slices.DeleteFunc(slices.Clone(grants), func(g Authorization) bool { return g.ID == r.ID })
		if len(kept) == len(grants) {
			return errors.New("revocation of an unknown authorization")
		}
		s.grants[e.ProjectID] = kept
	case EventStarted, EventStopped, EventResult:
		return s.applyRun(event, e)
	default:
		return errors.New("unknown event")
	}
	return nil
}

// match finds one authorization that covers all of r. Otherwise it reports how
// far the closest one got.
func (s *state) match(r CheckRequest, now time.Time) (Authorization, Reason) {
	if !s.enabled[r.ProjectID] {
		return Authorization{}, NotEnabled
	}
	reasons := []Reason{NotAuthorized, ImageMismatch, FindingMismatch, RouteMismatch, Expired}
	closest := 0
	for _, g := range s.grants[r.ProjectID] {
		reached := 0
		switch {
		case g.ImageDigest != r.ImageDigest:
			reached = 1
		case !slices.Contains(g.FindingIDs, r.FindingID):
			reached = 2
		case g.Route != r.Route:
			reached = 3
		case g.ExpiredAt(now):
			reached = 4
		default:
			return g, ""
		}
		closest = max(closest, reached)
	}
	return Authorization{}, reasons[closest]
}

func isLowerHex(s string, length int) bool {
	return len(s) == length && strings.Trim(s, "0123456789abcdef") == ""
}
