package scans

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/agents/reporter"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/store"
)

// MaxBodyBytes bounds every request body the scan API reads.
const MaxBodyBytes = 64 << 10

const (
	defaultPageSize = 20
	maxPageSize     = 100
	// heartbeat keeps idle event streams from being dropped by proxies or
	// the browser while an agent works.
	heartbeat = 15 * time.Second
)

var (
	scanIDPattern    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	projectIDPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

// Handler serves /api/scans and /api/projects. Authentication and the other
// request checks are the caller's job (see package api). Methods are checked
// here so that every error, 404 and 405 included, is JSON.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/scans", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.list(w, r)
		case http.MethodPost:
			s.create(w, r)
		default:
			methodNotAllowed(w, "GET, POST")
		}
	})
	mux.HandleFunc("/api/scans/{id}", s.withScanID(func(w http.ResponseWriter, r *http.Request, id string) {
		switch r.Method {
		case http.MethodGet:
			s.get(w, r, id)
		case http.MethodDelete:
			s.cancel(w, r, id)
		default:
			methodNotAllowed(w, "GET, DELETE")
		}
	}))
	mux.HandleFunc("/api/scans/{id}/result", s.withScanID(getOnly(s.result)))
	mux.HandleFunc("/api/scans/{id}/report", s.withScanID(getOnly(s.report)))
	mux.HandleFunc("/api/scans/{id}/events", s.withScanID(getOnly(s.events)))
	mux.HandleFunc("/api/projects", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.projects(w, r)
	})
	mux.HandleFunc("/api/projects/{id}/dashboard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		id := r.PathValue("id")
		if !projectIDPattern.MatchString(id) {
			WriteError(w, http.StatusNotFound, "project not found")
			return
		}
		s.serveDashboard(w, r, id)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusNotFound, "not found")
	})
	return mux
}

type scanHandler func(w http.ResponseWriter, r *http.Request, id string)

func (s *Service) withScanID(h scanHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !scanIDPattern.MatchString(id) {
			WriteError(w, http.StatusNotFound, errNotFound.Error())
			return
		}
		h(w, r, id)
	}
}

func getOnly(h scanHandler) scanHandler {
	return func(w http.ResponseWriter, r *http.Request, id string) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		h(w, r, id)
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// WriteError writes {"error": msg}. msg must be safe to show: no paths,
// stack traces or internal error text.
func WriteError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func internalError(w http.ResponseWriter) {
	WriteError(w, http.StatusInternalServerError, "internal error")
}

// decodeStrict reads exactly one JSON object with only known fields.
func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		WriteError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	body := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		if _, extra := dec.Token(); extra != io.EOF {
			err = errors.New("trailing data")
		}
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		WriteError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", MaxBodyBytes))
		return false
	case err != nil:
		// Decoder messages can quote the input; report only the category.
		WriteError(w, http.StatusBadRequest, "invalid JSON body: expected one object with target, scope, authorized, ai and source")
		return false
	}
	return true
}

func (s *Service) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	id, err := s.Submit(r.Context(), req)
	switch {
	case err == nil:
		w.Header().Set("Location", "/api/scans/"+id)
		writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "status": string(store.ScanQueued)})
	case errors.Is(err, scanrun.ErrNoTarget):
		WriteError(w, http.StatusBadRequest, "target does not exist")
	case errors.Is(err, recon.ErrNoManifest):
		WriteError(w, http.StatusBadRequest, "target has no recognized manifest")
	case errors.Is(err, errNotAuthorized), errors.Is(err, errBadAI), errors.Is(err, errNoModels),
		errors.Is(err, errBadModels), errors.Is(err, errScopeTooLong):
		WriteError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errQueueFull), errors.Is(err, errClosed):
		WriteError(w, http.StatusServiceUnavailable, err.Error())
	default:
		internalError(w)
	}
}

// scanView is the public state of a scan.
type scanView struct {
	ID         string          `json:"id"`
	ProjectID  string          `json:"project_id"`
	Target     string          `json:"target"`
	Scope      string          `json:"scope"`
	AIMode     string          `json:"ai_mode"`
	AIProvider string          `json:"ai_provider,omitempty"`
	Status     string          `json:"status"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	DurationMS *int64          `json:"duration_ms,omitempty"`
	Error      string          `json:"error,omitempty"`
	Summary    json.RawMessage `json:"summary,omitempty"`
}

func view(r store.ScanRecord) scanView {
	v := scanView{ID: r.ID, ProjectID: r.ProjectID, Target: r.Target, Scope: r.Scope, AIMode: r.AIMode, AIProvider: r.AIProvider,
		Status: string(r.Status), CreatedAt: r.CreatedAt, Error: r.Error, Summary: json.RawMessage(r.Summary)}
	if !r.StartedAt.IsZero() {
		v.StartedAt = &r.StartedAt
	}
	if !r.FinishedAt.IsZero() {
		v.FinishedAt = &r.FinishedAt
	}
	if !r.StartedAt.IsZero() && !r.FinishedAt.IsZero() {
		d := duration(r)
		v.DurationMS = &d
	}
	return v
}

func queryInt(r *http.Request, name string, fallback, lo, hi int) (int, bool) {
	text := r.URL.Query().Get(name)
	if text == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	limit, ok := queryInt(r, "limit", defaultPageSize, 1, maxPageSize)
	if !ok {
		WriteError(w, http.StatusBadRequest, fmt.Sprintf("limit must be between 1 and %d", maxPageSize))
		return
	}
	offset, ok := queryInt(r, "offset", 0, 0, 1<<30)
	if !ok {
		WriteError(w, http.StatusBadRequest, "offset must be a non-negative integer")
		return
	}
	project := r.URL.Query().Get("project")
	if project != "" && !projectIDPattern.MatchString(project) {
		WriteError(w, http.StatusBadRequest, "invalid project")
		return
	}
	records, err := s.store.Scans(r.Context(), store.ScanQuery{ProjectID: project, Limit: limit, Offset: offset})
	if err != nil {
		internalError(w)
		return
	}
	views := make([]scanView, 0, len(records))
	for _, rec := range records {
		views = append(views, view(rec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": views, "limit": limit, "offset": offset})
}

func (s *Service) load(w http.ResponseWriter, r *http.Request, id string) (store.ScanRecord, bool) {
	record, ok, err := s.store.Scan(r.Context(), id)
	if err != nil {
		internalError(w)
		return record, false
	}
	if !ok {
		WriteError(w, http.StatusNotFound, errNotFound.Error())
		return record, false
	}
	return record, true
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, id string) {
	if record, ok := s.load(w, r, id); ok {
		writeJSON(w, http.StatusOK, view(record))
	}
}

func (s *Service) cancel(w http.ResponseWriter, r *http.Request, id string) {
	err := s.Cancel(r.Context(), id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
	case errors.Is(err, errNotFound):
		WriteError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errFinished):
		WriteError(w, http.StatusConflict, err.Error())
	default:
		internalError(w)
	}
}

func (s *Service) completed(w http.ResponseWriter, r *http.Request, id string) (store.ScanRecord, bool) {
	record, ok := s.load(w, r, id)
	if !ok {
		return record, false
	}
	if record.Status != store.ScanCompleted {
		WriteError(w, http.StatusConflict, "scan is "+string(record.Status)+", not completed")
		return record, false
	}
	return record, true
}

func (s *Service) result(w http.ResponseWriter, r *http.Request, id string) {
	record, ok := s.completed(w, r, id)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(record.Result)
}

func (s *Service) report(w http.ResponseWriter, r *http.Request, id string) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}
	lang := reporter.Lang(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = reporter.ES
	}
	if format != "md" && format != "json" && format != "html" {
		WriteError(w, http.StatusBadRequest, `format must be "md", "json" or "html"`)
		return
	}
	if lang != reporter.ES && lang != reporter.EN {
		WriteError(w, http.StatusBadRequest, `lang must be "es" or "en"`)
		return
	}
	record, ok := s.completed(w, r, id)
	if !ok {
		return
	}
	stored, err := decodeStored(record.Result)
	if err != nil {
		internalError(w)
		return
	}
	scan, err := stored.scan()
	if err != nil {
		internalError(w)
		return
	}
	var out bytes.Buffer
	contentType := "text/markdown; charset=utf-8"
	if format == "html" {
		contentType = "text/html; charset=utf-8"
		err = reporter.WriteHTML(&out, scan, lang)
	} else if format == "json" {
		contentType = "application/json; charset=utf-8"
		err = reporter.WriteJSONLang(&out, scan, lang)
	} else {
		err = reporter.WriteMarkdownLang(&out, scan, lang)
	}
	if err != nil {
		internalError(w)
		return
	}
	w.Header().Set("Content-Type", contentType)
	if format == "html" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pim-report-%s.html"`, id))
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out.Bytes())
}

// events streams a scan's events as server-sent events: first those already
// emitted, then new ones, and a final "end" event with the scan's status.
// A reconnecting client may send Last-Event-ID to skip what it has seen.
func (s *Service) events(w http.ResponseWriter, r *http.Request, id string) {
	skip := 0
	if last, err := strconv.Atoi(r.Header.Get("Last-Event-ID")); err == nil && last > 0 {
		skip = last
	}
	h, active := s.active(id)
	if !active {
		record, ok := s.load(w, r, id)
		if !ok {
			return
		}
		if record.Status == store.ScanQueued || record.Status == store.ScanRunning {
			// Submitted between the two lookups.
			h, active = s.active(id)
		}
		if !active {
			replay(w, record, skip)
			return
		}
	}
	sse := startSSE(w)
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	sent := skip
	for {
		next, done, changed := h.since(sent)
		for _, e := range next {
			sent++
			sse.event(sent, e)
		}
		if done {
			status := store.ScanFailed
			if record, ok, err := s.store.Scan(context.WithoutCancel(r.Context()), id); err == nil && ok {
				status = record.Status
			}
			sse.end(status)
			return
		}
		select {
		case <-changed:
		case <-ticker.C:
			sse.comment()
		case <-r.Context().Done():
			return
		}
	}
}

func replay(w http.ResponseWriter, record store.ScanRecord, skip int) {
	var events []orchestrator.Event
	if len(record.Events) > 0 {
		if err := json.Unmarshal(record.Events, &events); err != nil {
			internalError(w)
			return
		}
	}
	sse := startSSE(w)
	for i := skip; i < len(events); i++ {
		sse.event(i+1, events[i])
	}
	sse.end(record.Status)
}

type sseWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func startSSE(w http.ResponseWriter) sseWriter {
	rc := http.NewResponseController(w)
	// A stream lasts as long as the scan, longer than the server's write
	// timeout; not every writer supports deadlines, which is fine.
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	return sseWriter{w: w, rc: rc}
}

func (s sseWriter) event(n int, e orchestrator.Event) {
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	// JSON has no raw newlines, so it fits on one data line.
	fmt.Fprintf(s.w, "id: %d\nevent: agent\ndata: %s\n\n", n, data)
	_ = s.rc.Flush()
}

func (s sseWriter) end(status store.ScanStatus) {
	data, _ := json.Marshal(map[string]string{"status": string(status)})
	fmt.Fprintf(s.w, "event: end\ndata: %s\n\n", data)
	_ = s.rc.Flush()
}

func (s sseWriter) comment() {
	fmt.Fprint(s.w, ": keep-alive\n\n")
	_ = s.rc.Flush()
}

type projectView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Ecosystem string    `json:"ecosystem"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Service) projects(w http.ResponseWriter, r *http.Request) {
	projects, err := s.store.Projects(r.Context())
	if err != nil {
		internalError(w)
		return
	}
	views := make([]projectView, 0, len(projects))
	for _, p := range projects {
		views = append(views, projectView{ID: p.ID, Name: p.Name, Path: p.Path, Ecosystem: p.Ecosystem, CreatedAt: p.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": views})
}

func (s *Service) serveDashboard(w http.ResponseWriter, r *http.Request, id string) {
	d, found, err := s.dashboard(r.Context(), id)
	switch {
	case !found && err == nil:
		WriteError(w, http.StatusNotFound, "project not found")
	case errors.Is(err, errNoCompleted):
		WriteError(w, http.StatusNotFound, err.Error())
	case err != nil:
		internalError(w)
	default:
		writeJSON(w, http.StatusOK, d)
	}
}
