package settings

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/Miguel7293/PiM/internal/methodology"
	"github.com/Miguel7293/PiM/internal/sources"
	"github.com/Miguel7293/PiM/internal/sources/epss"
	"github.com/Miguel7293/PiM/internal/sources/kev"
	"github.com/Miguel7293/PiM/internal/sources/nvd"
)

// sourceNames lists the mirrors in the order they are updated and shown.
var sourceNames = []string{"osv", "nvd", "kev", "epss"}

// Mirror and update states.
const (
	stateNever    = "never"    // no data yet
	stateOK       = "ok"       // data present, last update did not fail
	statePartial  = "partial"  // NVD stopped midway; the next update resumes it
	stateUpdating = "updating" // an update of this source is queued or running
	stateError    = "error"    // the last update of this source failed

	statePending = "pending"
	stateRunning = "running"
	stateDone    = "done"
)

type mirrorView struct {
	Source    string     `json:"source"`
	Ecosystem string     `json:"ecosystem,omitempty"`
	UpdatedAt *time.Time `json:"updated_at"`
	Records   int64      `json:"records"`
	Status    string     `json:"status"`
}

type methodologyView struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Date    string `json:"date"`
	URL     string `json:"url"`
}

func (s *Service) mirrors(w http.ResponseWriter, r *http.Request) {
	data, err := s.readMirrors(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the local mirrors")
		return
	}
	s.mu.Lock()
	job := s.update
	var progress map[string]string
	if job != nil {
		progress = map[string]string{}
		for _, p := range job.Sources {
			progress[p.Source] = p.State
		}
	}
	s.mu.Unlock()
	status := func(source string, updated *time.Time, partial bool) string {
		switch progress[source] {
		case statePending, stateRunning:
			return stateUpdating
		case stateError:
			return stateError
		}
		switch {
		case partial:
			return statePartial
		case updated == nil:
			return stateNever
		}
		return stateOK
	}
	views := make([]mirrorView, 0, len(s.ecosystems)+3)
	for _, eco := range s.ecosystems {
		run := data.osv[eco]
		views = append(views, mirrorView{Source: "osv", Ecosystem: eco, UpdatedAt: run.at, Records: run.count, Status: status("osv", run.at, false)})
	}
	views = append(views,
		mirrorView{Source: "nvd", UpdatedAt: data.nvd.at, Records: data.nvd.count, Status: status("nvd", data.nvd.at, data.nvdPartial)},
		mirrorView{Source: "kev", UpdatedAt: data.kev.at, Records: data.kev.count, Status: status("kev", data.kev.at, false)},
		mirrorView{Source: "epss", UpdatedAt: data.epss.at, Records: data.epss.count, Status: status("epss", data.epss.at, false)},
	)
	var embedded []methodologyView
	for _, src := range methodology.Sources() {
		embedded = append(embedded, methodologyView{Name: src.Name, Version: src.Version, Date: src.Date, URL: src.URL})
	}
	writeJSON(w, http.StatusOK, map[string]any{"mirrors": views, "methodology": embedded})
}

type sourceProgress struct {
	Source string `json:"source"`
	State  string `json:"state"`
	Error  string `json:"error,omitempty"`
}

// updateJob is guarded by Service.mu.
type updateJob struct {
	State      string           `json:"state"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
	Sources    []sourceProgress `json:"sources"`
}

func (j *updateJob) snapshot() updateJob {
	c := *j
	c.Sources = slices.Clone(j.Sources)
	return c
}

func (s *Service) updateStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.update == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "idle", "sources": []sourceProgress{}})
		return
	}
	writeJSON(w, http.StatusOK, s.update.snapshot())
}

// startUpdate runs the requested updates in the background, one source
// after another. Only one update runs at a time.
func (s *Service) startUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sources []string `json:"sources"`
	}
	if err := decodeBody(r, &body); err != nil {
		bodyError(w, err)
		return
	}
	if len(body.Sources) == 0 {
		writeError(w, http.StatusBadRequest, `"sources" must list at least one of osv, nvd, kev, epss`)
		return
	}
	seen := map[string]bool{}
	for _, name := range body.Sources {
		if !slices.Contains(sourceNames, name) {
			writeError(w, http.StatusBadRequest, "unknown source; use osv, nvd, kev or epss")
			return
		}
		if seen[name] {
			writeError(w, http.StatusBadRequest, "duplicate source")
			return
		}
		seen[name] = true
	}
	job := &updateJob{State: stateRunning, StartedAt: s.now()}
	for _, name := range sourceNames {
		if seen[name] {
			job.Sources = append(job.Sources, sourceProgress{Source: name, State: statePending})
		}
	}
	s.mu.Lock()
	if s.update != nil && s.update.State == stateRunning {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "a mirror update is already running")
		return
	}
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "the server is shutting down")
		return
	}
	s.update = job
	snapshot := job.snapshot()
	s.wg.Add(1)
	s.mu.Unlock()
	go s.runUpdate(job)
	writeJSON(w, http.StatusAccepted, snapshot)
}

func (s *Service) runUpdate(job *updateJob) {
	defer s.wg.Done()
	failed := false
	for i := range job.Sources {
		s.mu.Lock()
		job.Sources[i].State = stateRunning
		name := job.Sources[i].Source
		s.mu.Unlock()
		err := s.ingest(s.ctx, name)
		s.mu.Lock()
		if err != nil {
			failed = true
			job.Sources[i].State = stateError
			// Source errors can name local paths and remote endpoints; the
			// CLI reports them in full.
			job.Sources[i].Error = `update failed; run "pim mirror update --source ` + name + `" for details`
		} else {
			job.Sources[i].State = stateDone
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	finished := s.now()
	job.FinishedAt = &finished
	job.State = stateDone
	if failed {
		job.State = stateError
	}
}

func (s *Service) ingest(ctx context.Context, name string) error {
	switch name {
	case "osv":
		for _, eco := range s.ecosystems {
			if err := (sources.OSVBulk{BaseURL: s.urls.osv}).Ingest(ctx, s.store, eco); err != nil {
				return err
			}
		}
		return nil
	case "nvd":
		endpoint := s.urls.nvd
		if endpoint == "" {
			endpoint = nvd.DefaultURL
		}
		u, err := url.Parse(endpoint)
		if err != nil {
			return fmt.Errorf("parse NVD URL: %w", err)
		}
		client := &http.Client{Timeout: 2 * time.Minute, Transport: nvdTransport{host: u.Host, key: s.secrets.Getenv("NVD_API_KEY")}}
		return (nvd.Client{URL: endpoint, HTTPClient: client}).Ingest(ctx, s.store)
	case "kev":
		return (kev.Client{URL: s.urls.kev}).Ingest(ctx, s.store)
	case "epss":
		return (epss.Client{URL: s.urls.epss}).Ingest(ctx, s.store)
	}
	return nil
}

// nvdTransport sends the NVD key, which may live only in the secret store,
// as the header the API expects, and only to the configured host: the client
// follows redirects, and a custom header would follow them too.
type nvdTransport struct{ host, key string }

func (t nvdTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Del("apiKey")
	if t.key != "" && req.URL.Host == t.host {
		req.Header.Set("apiKey", t.key)
	}
	return http.DefaultTransport.RoundTrip(req)
}
