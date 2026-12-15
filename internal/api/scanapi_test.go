package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/store"
)

// npmTarget is the same small project the CLI pipeline tests scan.
func npmTarget(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo-app")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"package.json":      `{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}}`,
		"package-lock.json": `{"name":"demo","lockfileVersion":2,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}},"node_modules/example":{"version":"1.0.0"}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// resolvedPath is the target as the API stores it: the temp dir may sit
// behind a link (/var -> /private/var on macOS).
func resolvedPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// fixtureStore fills every mirror from local data; no test reaches the network.
func fixtureStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	vuln := store.Vuln{ID: "OSV-TEST-1", Aliases: []string{"CVE-2025-1234"}, Affected: []store.Affected{{
		Package: store.Package{Ecosystem: "npm", Name: "example"},
		Ranges:  []store.Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.2.0"}}}},
	}}}
	if err := s.ReplaceOSV(ctx, "npm", func(emit func(store.Vuln) error) error { return emit(vuln) }); err != nil {
		t.Fatal(err)
	}
	score := 9.8
	record := store.NVDRecord{CVEID: "CVE-2025-1234", Published: "2025-01-01T00:00:00Z", LastModified: "2025-01-01T00:00:00Z",
		CVSS3Score: &score, CVSS3Vector: "CVSS:3.1/test", CWEIDs: []string{"CWE-287", "CWE-494", "CWE-400"}}
	if err := s.SaveNVDPage(ctx, []store.NVDRecord{record}, store.NVDSyncState{SyncedUntil: time.Now().UTC().Format(time.RFC3339Nano)}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, func(emit func(store.KEVEntry) error) error {
		return emit(store.KEVEntry{CVEID: "CVE-2025-1234", Vendor: "v", Product: "p", Name: "n"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, "2026-12-01", func(emit func(store.EPSSScore) error) error {
		return emit(store.EPSSScore{CVEID: "CVE-2025-1234", Score: 0.4, Percentile: 0.9})
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

type apiClient struct {
	t      *testing.T
	server *httptest.Server
}

func newScanAPI(t *testing.T, s *store.SQLiteStore) *apiClient {
	t.Helper()
	svc, err := scans.New(scans.Options{Store: s})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newHandler(builtUI(), Config{Token: testToken, API: svc.Handler()}))
	t.Cleanup(func() {
		svc.Close()
		server.Close()
	})
	return &apiClient{t: t, server: server}
}

func (c *apiClient) request(method, path, body string) *http.Request {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	r, err := http.NewRequest(method, c.server.URL+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+testToken)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func (c *apiClient) do(r *http.Request) (*http.Response, []byte) {
	c.t.Helper()
	resp, err := c.server.Client().Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp, data
}

func (c *apiClient) call(method, path, body string, want int) []byte {
	c.t.Helper()
	resp, data := c.do(c.request(method, path, body))
	if resp.StatusCode != want {
		c.t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, data)
	}
	return data
}

func (c *apiClient) wantError(r *http.Request, status int) {
	c.t.Helper()
	resp, data := c.do(r)
	var body map[string]string
	if resp.StatusCode != status || json.Unmarshal(data, &body) != nil || body["error"] == "" {
		c.t.Fatalf("%s %s = %d %s, want %d with a JSON error", r.Method, r.URL.Path, resp.StatusCode, data, status)
	}
	if strings.Contains(string(data), string(filepath.Separator)+"Temp") || strings.Contains(string(data), "goroutine") {
		c.t.Fatalf("error leaks internals: %s", data)
	}
}

func createBody(target string, extra string) string {
	data, _ := json.Marshal(target)
	return fmt.Sprintf(`{"target":%s,"scope":"demo","authorized":true,"ai":"none"%s}`, data, extra)
}

func TestScanAPIRejectsBadRequests(t *testing.T) {
	c := newScanAPI(t, fixtureStore(t))
	target := npmTarget(t)
	id := strings.Repeat("a", 32)

	endpoints := [][2]string{
		{"GET", "/api/scans"}, {"POST", "/api/scans"}, {"GET", "/api/scans/" + id}, {"DELETE", "/api/scans/" + id},
		{"GET", "/api/scans/" + id + "/result"}, {"GET", "/api/scans/" + id + "/report"}, {"GET", "/api/scans/" + id + "/events"},
		{"GET", "/api/projects"}, {"GET", "/api/projects/0123456789ab/dashboard"},
	}
	for _, e := range endpoints {
		r := c.request(e[0], e[1], "")
		r.Header.Del("Authorization")
		c.wantError(r, http.StatusUnauthorized)

		r = c.request(e[0], e[1], "")
		r.Host = "rebind.example" + c.server.URL[strings.LastIndex(c.server.URL, ":"):]
		c.wantError(r, http.StatusForbidden)

		r = c.request(e[0], e[1], "")
		r.Header.Set("Origin", "http://evil.example")
		c.wantError(r, http.StatusForbidden)
	}

	for name, body := range map[string]string{
		"not authorized":   strings.Replace(createBody(target, ""), `"authorized":true`, `"authorized":false`, 1),
		"no authorized":    fmt.Sprintf(`{"target":%q}`, filepath.ToSlash(target)),
		"missing target":   createBody(filepath.Join(target, "missing"), ""),
		"no manifest":      createBody(t.TempDir(), ""),
		"empty target":     createBody("", ""),
		"unc target":       createBody(`\\pim-test.invalid\share`, ""),
		"unknown field":    createBody(target, `,"extra":1`),
		"unknown ai":       strings.Replace(createBody(target, ""), `"ai":"none"`, `"ai":"cloud"`, 1),
		"config ai":        strings.Replace(createBody(target, ""), `"ai":"none"`, `"ai":"config"`, 1),
		"trailing data":    createBody(target, "") + `{}`,
		"not an object":    `[]`,
		"scope too long":   strings.Replace(createBody(target, ""), `"scope":"demo"`, `"scope":"`+strings.Repeat("s", 1001)+`"`, 1),
		"malformed json":   `{"target":`,
		"wrong field type": `{"target":1,"authorized":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			c.wantError(c.request("POST", "/api/scans", body), http.StatusBadRequest)
		})
	}

	r := c.request("POST", "/api/scans", createBody(target, ""))
	r.Header.Set("Content-Type", "text/plain")
	c.wantError(r, http.StatusUnsupportedMediaType)

	big := createBody(target, `,"pad":"`+strings.Repeat("x", 64<<10)+`"`)
	c.wantError(c.request("POST", "/api/scans", big), http.StatusRequestEntityTooLarge)
	r = c.request("POST", "/api/scans", big)
	r.ContentLength = -1
	r.Body = io.NopCloser(strings.NewReader(big))
	c.wantError(r, http.StatusRequestEntityTooLarge)

	for _, path := range []string{"/api/scans/" + id, "/api/scans/" + id + "/result", "/api/scans/not-an-id", "/api/projects/0123456789ab/dashboard", "/api/projects/x/dashboard", "/api/nothing"} {
		c.wantError(c.request("GET", path, ""), http.StatusNotFound)
	}
	c.wantError(c.request("DELETE", "/api/scans/"+id, ""), http.StatusNotFound)
	c.wantError(c.request("PUT", "/api/scans", ""), http.StatusMethodNotAllowed)
	c.wantError(c.request("POST", "/api/scans/"+id+"/result", ""), http.StatusMethodNotAllowed)
	for _, query := range []string{"limit=0", "limit=101", "limit=x", "offset=-1", "project=../x"} {
		c.wantError(c.request("GET", "/api/scans?"+query, ""), http.StatusBadRequest)
	}
}

type sseEvent struct {
	id, name, data string
}

func readSSE(t *testing.T, body io.Reader) []sseEvent {
	t.Helper()
	var events []sseEvent
	var cur sseEvent
	scanner := bufio.NewScanner(body)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if cur.name != "" {
				events = append(events, cur)
				if cur.name == "end" {
					return events
				}
			}
			cur = sseEvent{}
		case strings.HasPrefix(line, "id: "):
			cur.id = line[4:]
		case strings.HasPrefix(line, "event: "):
			cur.name = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.data = line[6:]
		}
	}
	t.Fatalf("stream ended without an end event: %v (%v)", events, scanner.Err())
	return nil
}

func TestScanAPIFullFlow(t *testing.T) {
	s := fixtureStore(t)
	c := newScanAPI(t, s)
	target := npmTarget(t)
	resolved := resolvedPath(t, target)

	var created struct{ ID, Status string }
	if err := json.Unmarshal(c.call("POST", "/api/scans", createBody(target, ""), http.StatusAccepted), &created); err != nil || len(created.ID) != 32 || created.Status != "queued" {
		t.Fatalf("created = %+v, %v", created, err)
	}

	resp, err := c.server.Client().Do(c.request("GET", "/api/scans/"+created.ID+"/events", ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	live := readSSE(t, resp.Body)
	resp.Body.Close()
	last := live[len(live)-1]
	if last.data != `{"status":"completed"}` {
		t.Fatalf("end event = %+v", last)
	}
	var agents []string
	for _, e := range live[:len(live)-1] {
		var ev struct {
			Agent, Kind string
			ScanID      string `json:"scan_id"`
		}
		if err := json.Unmarshal([]byte(e.data), &ev); err != nil || ev.ScanID != created.ID || e.name != "agent" {
			t.Fatalf("event %+v: %v", e, err)
		}
		if ev.Kind == "started" && !slices.Contains(agents, ev.Agent) {
			agents = append(agents, ev.Agent)
		}
	}
	if want := []string{"recon", "osint", "prioritize", "attackgraph", "verifier"}; !slices.Equal(agents, want) {
		t.Fatalf("agents = %v, want %v", agents, want)
	}

	// Replay after the fact, and resume after the second event.
	replay := c.request("GET", "/api/scans/"+created.ID+"/events", "")
	resp, data := c.do(replay)
	if resp.StatusCode != http.StatusOK || strings.Count(string(data), "event: agent") != len(live)-1 {
		t.Fatalf("replay = %d %s", resp.StatusCode, data)
	}
	replay = c.request("GET", "/api/scans/"+created.ID+"/events", "")
	replay.Header.Set("Last-Event-ID", "2")
	if _, data = c.do(replay); strings.Count(string(data), "event: agent") != len(live)-3 || !strings.Contains(string(data), "id: 3\n") {
		t.Fatalf("resumed replay = %s", data)
	}

	var status struct {
		ID, Status, Target string
		ProjectID          string `json:"project_id"`
		Summary            struct {
			Findings int
			KEV      int
			Paths    int
		}
		DurationMS *int64 `json:"duration_ms"`
	}
	if err := json.Unmarshal(c.call("GET", "/api/scans/"+created.ID, "", http.StatusOK), &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "completed" || status.Target != resolved || status.Summary.Findings != 1 || status.Summary.KEV != 1 || status.Summary.Paths == 0 || status.DurationMS == nil {
		t.Fatalf("status = %+v", status)
	}

	var result struct {
		ID       string
		Findings struct {
			Findings []struct{ Severity, Status string }
		}
		Paths    []json.RawMessage
		Coverage struct{ Tactics []json.RawMessage }
	}
	if err := json.Unmarshal(c.call("GET", "/api/scans/"+created.ID+"/result", "", http.StatusOK), &result); err != nil {
		t.Fatal(err)
	}
	if result.ID != created.ID || len(result.Findings.Findings) != 1 || result.Findings.Findings[0].Severity != "critical" || len(result.Paths) == 0 || len(result.Coverage.Tactics) != 15 {
		t.Fatalf("result = %+v", result)
	}

	md := string(c.call("GET", "/api/scans/"+created.ID+"/report", "", http.StatusOK))
	if !strings.Contains(md, "OSV-TEST-1") || !strings.HasPrefix(md, "# ") {
		t.Fatalf("markdown report = %s", md)
	}
	en := string(c.call("GET", "/api/scans/"+created.ID+"/report?format=md&lang=en", "", http.StatusOK))
	if en == md {
		t.Fatal("English report equals the Spanish one")
	}
	var report struct {
		Language string
		Findings []json.RawMessage
		Paths    []json.RawMessage
	}
	if err := json.Unmarshal(c.call("GET", "/api/scans/"+created.ID+"/report?format=json&lang=en", "", http.StatusOK), &report); err != nil || report.Language != "en" || len(report.Findings) != 1 || len(report.Paths) == 0 {
		t.Fatalf("json report = %+v, %v", report, err)
	}
	for _, query := range []string{"format=pdf", "lang=fr"} {
		c.wantError(c.request("GET", "/api/scans/"+created.ID+"/report?"+query, ""), http.StatusBadRequest)
	}
	c.wantError(c.request("DELETE", "/api/scans/"+created.ID, ""), http.StatusConflict)

	var list struct {
		Scans []struct{ ID string }
		Limit int
	}
	if err := json.Unmarshal(c.call("GET", "/api/scans?limit=5&project="+status.ProjectID, "", http.StatusOK), &list); err != nil || len(list.Scans) != 1 || list.Limit != 5 {
		t.Fatalf("list = %+v, %v", list, err)
	}

	var projects struct {
		Projects []struct{ ID, Name, Path, Ecosystem string }
	}
	if err := json.Unmarshal(c.call("GET", "/api/projects", "", http.StatusOK), &projects); err != nil || len(projects.Projects) != 1 {
		t.Fatalf("projects = %+v, %v", projects, err)
	}
	p := projects.Projects[0]
	if p.ID != status.ProjectID || p.ID != scans.ProjectID(resolved) || p.Name != "demo-app" || p.Path != resolved || p.Ecosystem != "npm" {
		t.Fatalf("project = %+v", p)
	}

	dashboard := c.call("GET", "/api/projects/"+p.ID+"/dashboard", "", http.StatusOK)
	checkDashboardContract(t, dashboard)
	var d struct {
		Project       struct{ ID, Name, Ecosystem string }
		LatestScan    struct{ ID string } `json:"latest_scan"`
		FindingsTotal int                 `json:"findings_total"`
		TopPath       *struct {
			Findings []struct{ ID string }
		} `json:"top_path"`
		Kpis struct {
			KEV, Fixable, Critical struct {
				Value  float64
				Series []float64
			}
		}
		PriorityFindings []struct {
			FixedIn string `json:"fixed_in"`
		} `json:"priority_findings"`
		RecentScans []struct{ ID, Outcome, Project string } `json:"recent_scans"`
	}
	if err := json.Unmarshal(dashboard, &d); err != nil {
		t.Fatal(err)
	}
	if d.Project.ID != p.ID || d.Project.Name != "demo-app" || d.Project.Ecosystem != "npm" || d.LatestScan.ID != created.ID || d.FindingsTotal != 1 ||
		d.TopPath == nil || len(d.TopPath.Findings) != 1 || d.Kpis.KEV.Value != 1 || d.Kpis.Fixable.Value != 1 || d.Kpis.Critical.Value != 1 ||
		len(d.Kpis.KEV.Series) != 1 || len(d.PriorityFindings) != 1 || d.PriorityFindings[0].FixedIn != "1.2.0" ||
		len(d.RecentScans) != 1 || d.RecentScans[0].Project != "demo-app" || d.RecentScans[0].Outcome != "completed" {
		t.Fatalf("dashboard = %s", dashboard)
	}
}

// checkDashboardContract compares the keys of every object in got with the
// sample of web/src/api/dashboardSample.ts, exported to testdata: each object
// must have the keys the sample always has and no key the contract lacks.
func checkDashboardContract(t *testing.T, got []byte) {
	t.Helper()
	sample, err := os.ReadFile(filepath.Join("scans", "testdata", "dashboard.sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if err := json.Unmarshal(sample, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &have); err != nil {
		t.Fatal(err)
	}
	// Optional keys of the contract that the sample happens not to use:
	// Finding fields from web/src/api/types.ts and graph edge attributes.
	optional := map[string][]string{
		"priority_findings[]":       {"aliases", "summary", "techniques", "fixed_in"},
		"priority_findings[].score": {"cvss", "cvss_vector", "epss", "kev", "priority"},
		"top_path.steps[]":          {"attrs"},
		"mirrors[]":                 {"updated_at", "version"},
		"recent_scans[]":            {"ai_provider"},
	}
	for _, problem := range compareShape("", want, have, optional) {
		t.Error(problem)
	}
}

func compareShape(path string, want, have any, optional map[string][]string) []string {
	var problems []string
	switch w := want.(type) {
	case map[string]any:
		if have == nil && path == "top_path" {
			return nil // null when the scan found no path
		}
		h, ok := have.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s: got %T, want object", path, have)}
		}
		if strings.HasSuffix(path, ".metrics") || strings.HasSuffix(path, ".attrs") {
			return nil // records keyed by data, not by the contract
		}
		var missing, extra []string
		for k := range w {
			if _, ok := h[k]; !ok && !slices.Contains(optional[path], k) {
				missing = append(missing, k)
			}
		}
		for k := range h {
			if _, ok := w[k]; !ok && !slices.Contains(optional[path], k) {
				extra = append(extra, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		if len(missing) > 0 || len(extra) > 0 {
			problems = append(problems, fmt.Sprintf("%s: missing keys %v, unexpected keys %v", path, missing, extra))
		}
		for k, wv := range w {
			if hv, ok := h[k]; ok {
				problems = append(problems, compareShape(join(path, k), wv, hv, optional)...)
			}
		}
	case []any:
		h, ok := have.([]any)
		if !ok {
			return []string{fmt.Sprintf("%s: got %T, want array", path, have)}
		}
		if len(w) == 0 {
			return nil
		}
		itemOptional := map[string][]string{}
		for k, v := range optional {
			itemOptional[k] = slices.Clone(v)
		}
		merged := sampleShape(path+"[]", w, itemOptional)
		for _, hv := range h {
			problems = append(problems, compareShape(path+"[]", merged, hv, itemOptional)...)
		}
	case nil:
	default:
		if fmt.Sprintf("%T", want) != fmt.Sprintf("%T", have) {
			problems = append(problems, fmt.Sprintf("%s: got %T, want %T", path, have, want))
		}
	}
	return problems
}

func TestContractCheckFindsDrift(t *testing.T) {
	sample, err := os.ReadFile(filepath.Join("scans", "testdata", "dashboard.sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	decode := func() map[string]any {
		var v map[string]any
		if err := json.Unmarshal(sample, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	want := decode()
	if problems := compareShape("", want, decode(), nil); len(problems) != 0 {
		t.Fatalf("sample against itself: %v", problems)
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing top-level key": func(d map[string]any) { delete(d, "paths_total") },
		"renamed nested key": func(d map[string]any) {
			risk := d["kpis"].(map[string]any)["risk"].(map[string]any)
			risk["previousAt"] = risk["previous_at"]
			delete(risk, "previous_at")
		},
		"extra key in array item": func(d map[string]any) {
			d["history"].([]any)[0].(map[string]any)["scanId"] = "x"
		},
		"wrong type": func(d map[string]any) { d["findings_total"] = "20" },
	} {
		have := decode()
		mutate(have)
		if problems := compareShape("", want, have, nil); len(problems) == 0 {
			t.Errorf("%s: drift not detected", name)
		}
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// sampleShape unions the keys of the sample's array items, nested objects
// included, so a key set on any item is allowed on all of them; keys that
// some items lack are added to optional under their path.
func sampleShape(path string, items []any, optional map[string][]string) any {
	counts := map[string]int{}
	values := map[string][]any{}
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return items[0]
		}
		for k, v := range obj {
			counts[k]++
			values[k] = append(values[k], v)
		}
	}
	merged := map[string]any{}
	for k, list := range values {
		if counts[k] < len(items) {
			optional[path] = append(optional[path], k)
		}
		objects := true
		for _, v := range list {
			if _, ok := v.(map[string]any); !ok {
				objects = false
			}
		}
		if objects {
			merged[k] = sampleShape(join(path, k), list, optional)
			continue
		}
		for _, v := range list {
			if merged[k] == nil {
				merged[k] = v
			}
		}
	}
	return merged
}
