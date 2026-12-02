package settings

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/secrets"
	"github.com/Miguel7293/PiM/internal/store"
)

type env struct {
	t       *testing.T
	dir     string
	svc     *Service
	server  *httptest.Server
	secrets *secrets.Store
	bodies  []string // every response body, for leak checks
}

func newEnv(t *testing.T, dir string, opts Options) *env {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	db, err := store.Open(filepath.Join(dir, "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	sec, err := secrets.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	opts.Store, opts.DBPath, opts.Secrets, opts.ModelsPath = db, filepath.Join(dir, "pim.db"), sec, filepath.Join(dir, "models.json")
	svc, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(svc.Handler())
	t.Cleanup(func() {
		server.Close()
		svc.Close()
	})
	return &env{t: t, dir: dir, svc: svc, server: server, secrets: sec}
}

func (e *env) call(method, path, body string) (int, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := e.server.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	e.bodies = append(e.bodies, string(data))
	return resp.StatusCode, data
}

func (e *env) expect(method, path, body string, status int, out any) {
	e.t.Helper()
	got, data := e.call(method, path, body)
	if got != status {
		e.t.Fatalf("%s %s = %d, want %d (body %s)", method, path, got, status, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			e.t.Fatalf("%s %s: decode %s: %v", method, path, data, err)
		}
	}
}

const validConfig = `{
 "models": {
  "claude": {"provider": "anthropic", "model": "claude-test", "key_env": "ANTHROPIC_API_KEY"},
  "local": {"provider": "ollama", "model": "llama-test", "base_url": "http://127.0.0.1:1"}
 },
 "agents": {"default": ["local"], "verifier": ["claude", "local"]},
 "cooldown_seconds": 30
}`

func TestModelsPersistAndReload(t *testing.T) {
	e := newEnv(t, "", Options{})
	var empty modelsView
	e.expect("GET", "/api/settings/models", "", 200, &empty)
	if empty.Configured || len(empty.Models) != 0 {
		t.Fatalf("empty config = %+v", empty)
	}

	literal := `{"models":{"m":{"provider":"anthropic","model":"x","api_key":"sk-literal-value"}},"agents":{"default":["m"]}}`
	status, body := e.call("PUT", "/api/settings/models", literal)
	if status != 400 || strings.Contains(string(body), "sk-literal-value") {
		t.Fatalf("literal key: %d %s", status, body)
	}
	for _, bad := range []string{`{`, `{"models":{}}`, `{"models":{"m":{"provider":"x","model":"y"}},"agents":{"default":["m"]}}`} {
		if status, body := e.call("PUT", "/api/settings/models", bad); status != 400 {
			t.Fatalf("PUT %s = %d %s", bad, status, body)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "models.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected config was written: %v", err)
	}

	var saved modelsView
	// The environment never counts as a configured key.
	t.Setenv("ANTHROPIC_API_KEY", "env-value")
	e.expect("PUT", "/api/settings/models", validConfig, 200, &saved)
	if !saved.Valid || saved.CooldownSeconds != 30 || saved.Models["claude"].KeyEnv != "ANTHROPIC_API_KEY" || saved.Models["claude"].KeyConfigured {
		t.Fatalf("saved = %+v", saved)
	}
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":"sk-stored-key"}`, 200, nil)
	for _, b := range e.bodies {
		if strings.Contains(b, "sk-stored-key") {
			t.Fatalf("key value in response %s", b)
		}
	}

	// A new service over the same files reads the configuration back.
	e.svc.Close()
	reloaded := newEnv(t, e.dir, Options{})
	var got modelsView
	reloaded.expect("GET", "/api/settings/models", "", 200, &got)
	if !got.Configured || !got.Valid || got.Models["local"].BaseURL != "http://127.0.0.1:1" ||
		strings.Join(got.Agents["verifier"], ",") != "claude,local" || !got.Models["claude"].KeyConfigured || got.Models["local"].KeyConfigured {
		t.Fatalf("reloaded = %+v", got)
	}
	for _, b := range reloaded.bodies {
		if strings.Contains(b, "sk-stored-key") {
			t.Fatalf("key value in response %s", b)
		}
	}
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temporary file left: %s", entry.Name())
		}
	}
}

func TestInvalidStoredConfigIsReported(t *testing.T) {
	e := newEnv(t, "", Options{})
	if err := os.WriteFile(filepath.Join(e.dir, "models.json"), []byte(`{"models":{"m":{"provider":"anthropic","model":"x","token":"sk-on-disk"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var got modelsView
	e.expect("GET", "/api/settings/models", "", 200, &got)
	if !got.Configured || got.Valid || got.Error == "" {
		t.Fatalf("got %+v", got)
	}
	e.expect("POST", "/api/settings/models/m/test", "", 409, nil)
	for _, b := range e.bodies {
		if strings.Contains(b, "sk-on-disk") {
			t.Fatalf("value in response %s", b)
		}
	}
}

func TestSecretValueNeverReturned(t *testing.T) {
	const value = "sk-very-secret-value-0123456789"
	official := fakeOfficial(t)
	e := newEnv(t, "", Options{})
	e.expect("PUT", "/api/settings/models", `{"models":{"claude":{"provider":"anthropic","model":"c","key_env":"ANTHROPIC_API_KEY"}},"agents":{"default":["claude"]}}`, 200, nil)

	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":"`+value+`"}`, 200, nil)
	if got, ok, err := e.secrets.Get("ANTHROPIC_API_KEY"); err != nil || !ok || got != value {
		t.Fatalf("stored = %q %v %v", got, ok, err)
	}
	var names struct{ Names []string }
	e.expect("GET", "/api/settings/secrets", "", 200, &names)
	if strings.Join(names.Names, ",") != "ANTHROPIC_API_KEY" {
		t.Fatalf("names = %v", names.Names)
	}
	var models modelsView
	e.expect("GET", "/api/settings/models", "", 200, &models)
	if !models.Models["claude"].KeyConfigured {
		t.Fatalf("key not reported as configured: %+v", models)
	}

	// Requests that fail must not echo the value either.
	e.expect("PUT", "/api/settings/secrets/lower_case", `{"value":"`+value+`"}`, 400, nil)
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":"`+value+`","extra":1}`, 400, nil)
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":`+value+`}`, 400, nil)
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":""}`, 400, nil)
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{}`, 400, nil)
	e.expect("GET", "/api/settings/secrets/ANTHROPIC_API_KEY", "", 405, nil)
	e.expect("GET", "/api/settings/mirrors", "", 200, nil)
	e.expect("GET", "/api/settings/mirrors/update", "", 200, nil)
	e.expect("POST", "/api/settings/models/claude/test", "", 200, nil)
	e.expect("GET", "/api/settings/unknown", "", 404, nil)
	e.expect("DELETE", "/api/settings/secrets/bad-name", "", 400, nil)

	e.expect("DELETE", "/api/settings/secrets/ANTHROPIC_API_KEY", "", 204, nil)
	e.expect("GET", "/api/settings/secrets", "", 200, &names)
	if len(names.Names) != 0 {
		t.Fatalf("names after delete = %v", names.Names)
	}
	e.expect("DELETE", "/api/settings/secrets/ANTHROPIC_API_KEY", "", 204, nil)

	if got := official.received(); len(got) != 1 || got[0] != "api.anthropic.com|x-api-key="+value {
		t.Fatalf("official endpoint received %q", got)
	}
	if len(e.bodies) < 15 {
		t.Fatalf("only %d responses checked", len(e.bodies))
	}
	for _, b := range e.bodies {
		if strings.Contains(b, value) || strings.Contains(b, "0123456789") {
			t.Fatalf("secret value in response %s", b)
		}
	}
}

func TestModelTestAgainstOllama(t *testing.T) {
	var mu sync.Mutex
	status := http.StatusOK
	var prompts []string
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Messages []struct{ Content string }
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/chat" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) != 1 {
			t.Errorf("request body: %v", err)
		}
		mu.Lock()
		prompts = append(prompts, req.Messages[0].Content)
		code := status
		mu.Unlock()
		w.WriteHeader(code)
		fmt.Fprint(w, `{"message":{"role":"assistant","content":"OK"}}`)
	}))
	defer ollama.Close()
	e := newEnv(t, "", Options{})
	cfg := fmt.Sprintf(`{"models":{"local":{"provider":"ollama","model":"llama-test","base_url":%q}},"agents":{"default":["local"]}}`, ollama.URL)
	e.expect("PUT", "/api/settings/models", cfg, 200, nil)

	var result testResult
	e.expect("POST", "/api/settings/models/local/test", "", 200, &result)
	if !result.OK || result.Failure != "" {
		t.Fatalf("ok case = %+v", result)
	}
	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	result = testResult{}
	e.expect("POST", "/api/settings/models/local/test", "", 200, &result)
	if result.OK || result.Failure != "server_error" || result.Status != 503 {
		t.Fatalf("failing server = %+v", result)
	}
	mu.Lock()
	status = http.StatusNotFound
	mu.Unlock()
	result = testResult{}
	e.expect("POST", "/api/settings/models/local/test", "", 200, &result)
	if result.OK || result.Failure != "http_status" || result.Status != 404 {
		t.Fatalf("missing model = %+v", result)
	}
	e.expect("POST", "/api/settings/models/nope/test", "", 404, nil)
	e.expect("GET", "/api/settings/models/local/test", "", 405, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, p := range prompts {
		if p != testPrompt {
			t.Fatalf("prompt = %q", p)
		}
	}
	if len(prompts) != 3 {
		t.Fatalf("prompts = %d", len(prompts))
	}
}

func TestModelTestWithoutConfig(t *testing.T) {
	e := newEnv(t, "", Options{})
	e.expect("POST", "/api/settings/models/local/test", "", 404, nil)
}

// mirrorServers serves all four sources from fixtures; gate, when set,
// holds the OSV download until it is closed.
type mirrorServers struct {
	opts      Options
	nvdKeys   chan string
	osvCalls  chan string
	gate      chan struct{}
	failEPSS  bool
	closeOnce sync.Once
}

func osvArchive(t *testing.T, ecosystem string, ids ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, id := range ids {
		f, err := w.Create(id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, `{"id":%q,"affected":[{"package":{"ecosystem":%q,"name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`, id, ecosystem)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newMirrorServers(t *testing.T, gated bool) *mirrorServers {
	t.Helper()
	m := &mirrorServers{nvdKeys: make(chan string, 10), osvCalls: make(chan string, 10)}
	if gated {
		m.gate = make(chan struct{})
		t.Cleanup(m.release)
	}
	archives := map[string][]byte{
		"/Go/all.zip":  osvArchive(t, "Go", "GO-1", "GO-2"),
		"/npm/all.zip": osvArchive(t, "npm", "NPM-1", "NPM-2", "NPM-3"),
	}
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.osvCalls <- r.URL.Path
		if m.gate != nil {
			select {
			case <-m.gate:
			case <-r.Context().Done():
				return
			}
		}
		data, ok := archives[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	nvdServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.nvdKeys <- r.Header.Get("apiKey")
		fmt.Fprint(w, `{"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-0001","published":"p","lastModified":"m"}},{"cve":{"id":"CVE-2024-0002","published":"p","lastModified":"m"}}]}`)
	}))
	kevServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"v","product":"p","vulnerabilityName":"n","dateAdded":"2024-01-01","dueDate":"2024-01-21","knownRansomwareCampaignUse":"Unknown","notes":""}]}`)
	}))
	var epssBody bytes.Buffer
	gz := gzip.NewWriter(&epssBody)
	fmt.Fprint(gz, "#model_version:v2025.03.14,score_date:2026-11-30T12:55:00Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\nCVE-2024-0002,0.1,0.2\nCVE-2024-0003,0.2,0.3\n")
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	epssServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.failEPSS {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Write(epssBody.Bytes())
	}))
	t.Cleanup(func() {
		m.release()
		osv.Close()
		nvdServer.Close()
		kevServer.Close()
		epssServer.Close()
	})
	m.opts = Options{OSVURL: osv.URL, NVDURL: nvdServer.URL, KEVURL: kevServer.URL, EPSSURL: epssServer.URL}
	return m
}

func (m *mirrorServers) release() {
	if m.gate != nil {
		m.closeOnce.Do(func() { close(m.gate) })
	}
}

func waitUpdate(t *testing.T, e *env) updateJob {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var job updateJob
		e.expect("GET", "/api/settings/mirrors/update", "", 200, &job)
		if job.State != stateRunning {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("update did not finish")
	return updateJob{}
}

type mirrorsResponse struct {
	Mirrors     []mirrorView
	Methodology []methodologyView
}

func TestMirrorUpdateAllSources(t *testing.T) {
	servers := newMirrorServers(t, false)
	e := newEnv(t, "", servers.opts)
	if err := e.secrets.Set("NVD_API_KEY", "nvd-secret-key"); err != nil {
		t.Fatal(err)
	}
	var before mirrorsResponse
	e.expect("GET", "/api/settings/mirrors", "", 200, &before)
	if len(before.Mirrors) != 5 || len(before.Methodology) == 0 {
		t.Fatalf("before = %+v", before)
	}
	for _, m := range before.Mirrors {
		if m.Status != stateNever || m.UpdatedAt != nil || m.Records != 0 {
			t.Fatalf("before update: %+v", m)
		}
	}

	var started updateJob
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["epss","kev","nvd","osv"]}`, 202, &started)
	if started.State != stateRunning || len(started.Sources) != 4 || started.Sources[0].Source != "osv" {
		t.Fatalf("started = %+v", started)
	}
	job := waitUpdate(t, e)
	if job.State != stateDone || job.FinishedAt == nil {
		t.Fatalf("job = %+v", job)
	}
	for _, s := range job.Sources {
		if s.State != stateDone {
			t.Fatalf("source %+v", s)
		}
	}
	if key := <-servers.nvdKeys; key != "nvd-secret-key" {
		t.Fatalf("NVD key header = %q", key)
	}

	var after mirrorsResponse
	e.expect("GET", "/api/settings/mirrors", "", 200, &after)
	want := map[string]int64{"osv/Go": 2, "osv/npm": 3, "nvd/": 2, "kev/": 1, "epss/": 3}
	for _, m := range after.Mirrors {
		key := m.Source + "/" + m.Ecosystem
		if m.Status != stateOK || m.UpdatedAt == nil || m.Records != want[key] {
			t.Fatalf("%s after update: %+v", key, m)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing mirrors %v", want)
	}
	for _, b := range e.bodies {
		if strings.Contains(b, "nvd-secret-key") {
			t.Fatalf("NVD key in response %s", b)
		}
	}
}

func TestMirrorUpdateFailureIsReported(t *testing.T) {
	servers := newMirrorServers(t, false)
	servers.failEPSS = true
	e := newEnv(t, "", servers.opts)
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["kev","epss"]}`, 202, nil)
	job := waitUpdate(t, e)
	if job.State != stateError || job.Sources[0].State != stateDone || job.Sources[1].State != stateError || job.Sources[1].Error == "" {
		t.Fatalf("job = %+v", job)
	}
	var after mirrorsResponse
	e.expect("GET", "/api/settings/mirrors", "", 200, &after)
	for _, m := range after.Mirrors {
		want := map[string]string{"osv": stateNever, "nvd": stateNever, "kev": stateOK, "epss": stateError}[m.Source]
		if m.Status != want {
			t.Fatalf("%+v, want status %s", m, want)
		}
	}
}

func TestMirrorUpdateConflict(t *testing.T) {
	servers := newMirrorServers(t, true)
	e := newEnv(t, "", servers.opts)
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["osv"]}`, 202, nil)
	<-servers.osvCalls // the update is running and blocked
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["kev"]}`, 409, nil)
	var during mirrorsResponse
	e.expect("GET", "/api/settings/mirrors", "", 200, &during)
	if during.Mirrors[0].Status != stateUpdating || during.Mirrors[2].Status != stateNever {
		t.Fatalf("during = %+v", during.Mirrors)
	}
	servers.release()
	if job := waitUpdate(t, e); job.State != stateDone {
		t.Fatalf("job = %+v", job)
	}
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["kev"]}`, 202, nil)
	waitUpdate(t, e)
}

func TestMirrorUpdateRejectsBadRequests(t *testing.T) {
	e := newEnv(t, "", Options{})
	for _, body := range []string{``, `{}`, `{"sources":[]}`, `{"sources":["osv","osv"]}`, `{"sources":["ftp"]}`, `{"sources":["OSV"]}`, `{"sources":["osv"],"x":1}`} {
		if status, data := e.call("POST", "/api/settings/mirrors/update", body); status != 400 {
			t.Fatalf("%q = %d %s", body, status, data)
		}
	}
	var idle struct{ State string }
	e.expect("GET", "/api/settings/mirrors/update", "", 200, &idle)
	if idle.State != "idle" {
		t.Fatalf("state = %q", idle.State)
	}
	e.expect("DELETE", "/api/settings/mirrors/update", "", 405, nil)
}

func TestCloseStopsRunningUpdate(t *testing.T) {
	servers := newMirrorServers(t, true)
	e := newEnv(t, "", servers.opts)
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["osv"]}`, 202, nil)
	<-servers.osvCalls
	done := make(chan struct{})
	go func() {
		e.svc.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not stop the update")
	}
	e.expect("POST", "/api/settings/mirrors/update", `{"sources":["kev"]}`, 503, nil)
}

func TestNVDKeyStaysOnConfiguredHost(t *testing.T) {
	var got []string
	record := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("apiKey"))
		w.WriteHeader(http.StatusNoContent)
	})
	other := httptest.NewServer(record)
	defer other.Close()
	nvdServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("apiKey"))
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer nvdServer.Close()
	client := &http.Client{Transport: nvdTransport{host: strings.TrimPrefix(nvdServer.URL, "http://"), key: "k"}}
	resp, err := client.Get(nvdServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if strings.Join(got, ",") != "k," {
		t.Fatalf("apiKey headers = %q", got)
	}
}
