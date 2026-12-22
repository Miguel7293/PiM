package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

// startedData describes what is about to run.
type startedData struct {
	Run           string `json:"run"`
	Authorization string `json:"authorization"`
	ImageDigest   string `json:"image_digest"`
	FindingID     string `json:"finding_id"`
	Route         string `json:"route"`
	Check         string `json:"check"`
}

type stoppedData struct {
	Run string `json:"run"`
}

type resultData struct {
	Run         string                    `json:"run"`
	ImageDigest string                    `json:"image_digest"`
	FindingID   string                    `json:"finding_id"`
	Check       string                    `json:"check"`
	Result      findings.ValidationResult `json:"result"`
	Reason      string                    `json:"reason,omitempty"`
}

func (d resultData) valid() bool {
	v := findings.Validation{Result: d.Result, Reason: d.Reason, Check: d.Check, ImageDigest: d.ImageDigest}
	return validRunID(d.Run) && validFindingID(d.FindingID) && validImage(d.ImageDigest) && d.Check != "" && v.Validate() == nil
}

type runState struct {
	project string
	ended   bool
}

func (s *state) applyRun(event Event, e store.PomEntry) error {
	var run string
	var err error
	valid := false
	switch event {
	case EventStarted:
		var d startedData
		err = json.Unmarshal([]byte(e.Data), &d)
		_, repeated := s.runs[d.Run]
		r := CheckRequest{ProjectID: e.ProjectID, ImageDigest: d.ImageDigest, FindingID: d.FindingID, Route: d.Route}
		run, valid = d.Run, !repeated && d.Authorization != "" && d.Check != "" && r.validate() == nil
	case EventStopped:
		var d stoppedData
		err = json.Unmarshal([]byte(e.Data), &d)
		run, valid = d.Run, true
	case EventResult:
		var d resultData
		err = json.Unmarshal([]byte(e.Data), &d)
		run, valid = d.Run, d.valid()
	}
	if err != nil {
		return fmt.Errorf("decode run: %w", err)
	}
	if known, ok := s.runs[run]; !valid || !validRunID(run) || ok && known.project != e.ProjectID {
		return errors.New("invalid run")
	}
	s.runs[run] = runState{e.ProjectID, event != EventStarted}
	return nil
}

// ValidateRun checks the format of what Check and Start will receive. It logs
// nothing and gives no permission.
func ValidateRun(actor string, r CheckRequest) error {
	if !validActor(actor) {
		return &DeniedError{Reason: InvalidActor}
	}
	if err := r.validate(); err != nil {
		return err
	}
	return nil
}

// Start repeats Check and logs the start of a run, in one transaction: a
// permission withdrawn before it always counts. Without a nil error nothing may
// be executed.
func (a *Authorizer) Start(ctx context.Context, actor string, r CheckRequest, run, check string) (Authorization, error) {
	t := attempt{action: ActionStart, project: r.ProjectID, actor: actor, request: r}
	early := t.validate()
	if early == nil {
		early = r.validate()
	}
	if early == nil && (!validRunID(run) || check == "") {
		early = &DeniedError{Reason: InvalidRun}
	}
	var match Authorization
	err := a.run(ctx, t, early, func(s *state, now time.Time) (*store.PomEntry, Reason) {
		if _, repeated := s.runs[run]; repeated {
			return nil, InvalidRun
		}
		var reason Reason
		if match, reason = s.match(r, now); reason != "" {
			return nil, reason
		}
		return must(entry(EventStarted, now, startedData{run, match.ID, r.ImageDigest, r.FindingID, r.Route, check}))
	})
	if err != nil {
		return Authorization{}, err
	}
	return match, nil
}

// Stopped logs that a run was stopped without a result. It adds nothing if the
// log already has its end, because the PiM that stops a run and the one that
// owns it both call it.
func (a *Authorizer) Stopped(ctx context.Context, actor, projectID, run string) error {
	t := attempt{action: ActionStop, project: projectID, actor: actor}
	early := t.validate()
	if early == nil && !validRunID(run) {
		early = &DeniedError{Reason: InvalidRun}
	}
	return a.run(ctx, t, early, func(s *state, now time.Time) (*store.PomEntry, Reason) {
		known, ok := s.runs[run]
		if ok && known.project != projectID {
			return nil, InvalidRun
		}
		if known.ended {
			return nil, ""
		}
		return must(entry(EventStopped, now, stoppedData{run}))
	})
}

// Finished logs the result of a run. A run that ended before Start has a result
// without a start.
func (a *Authorizer) Finished(ctx context.Context, actor, projectID, findingID, run string, v findings.Validation) error {
	t := attempt{action: ActionResult, project: projectID, actor: actor}
	early := t.validate()
	data := resultData{run, v.ImageDigest, findingID, v.Check, v.Result, v.Reason}
	if early == nil && !data.valid() {
		early = &DeniedError{Reason: InvalidResult}
	}
	return a.run(ctx, t, early, func(s *state, now time.Time) (*store.PomEntry, Reason) {
		if known, ok := s.runs[run]; ok && known.project != projectID {
			return nil, InvalidRun
		}
		return must(entry(EventResult, now, data))
	})
}

// RunProject returns the project of a run that the log knows.
func (a *Authorizer) RunProject(ctx context.Context, run string) (projectID string, ok bool, err error) {
	log, err := a.store.PomLog(ctx)
	if err != nil {
		return "", false, err
	}
	s, err := replay(log)
	if err != nil {
		return "", false, err
	}
	known, ok := s.runs[run]
	return known.project, ok, nil
}
