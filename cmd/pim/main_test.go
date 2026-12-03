package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/api"
	"github.com/Miguel7293/PiM/internal/scanrun"
)

func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}}`, "package-lock.json": `{"name":"demo","lockfileVersion":2,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}},"node_modules/example":{"version":"1.0.0"}}}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestAllMirrorsAndPrioritizedScan(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("v.json")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, `{"id":"OSV-TEST-1","aliases":["CVE-2025-1234"],"affected":[{"package":{"ecosystem":"npm","name":"example"},"versions":["1.0.0"]}]}`)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	g := gzip.NewWriter(&compressed)
	io.WriteString(g, "#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2025-1234,0.5,0.9\n")
	if err = g.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/all.zip":
			w.Write(archive.Bytes())
		case "/nvd":
			io.WriteString(w, `{"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/test"}}]}}}]}`)
		case "/kev":
			io.WriteString(w, `{"count":1,"vulnerabilities":[{"cveID":"CVE-2025-1234","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Known"}]}`)
		case "/epss":
			w.Write(compressed.Bytes())
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	db := filepath.Join(t.TempDir(), "mirror.db")
	var out, stderr bytes.Buffer
	args := []string{"mirror", "update", "--db", db, "--ecosystem", "npm", "--osv-url", server.URL, "--nvd-url", server.URL + "/nvd", "--kev-url", server.URL + "/kev", "--epss-url", server.URL + "/epss"}
	if err := run(context.Background(), args, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"osv", "nvd", "kev", "epss"} {
		if !strings.Contains(out.String(), name+": actualizado") {
			t.Fatal(out.String())
		}
	}
	out.Reset()
	stderr.Reset()
	if err := run(context.Background(), []string{"scan", fixture(t), "--db", db}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Crítica") || !strings.Contains(out.String(), "OSV-TEST-1") {
		t.Fatal(out.String())
	}
	if strings.Contains(stderr.String(), "espejo nvd vacio") {
		t.Fatal(stderr.String())
	}
}
func TestMirrorAndScan(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("v.json")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, `{"id":"OSV-TEST-1","summary":"test advisory","affected":[{"package":{"ecosystem":"npm","name":"example"},"versions":["1.0.0"]}]}`)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/all.zip" {
			t.Errorf("path: %s", r.URL.Path)
		}
		w.Write(archive.Bytes())
	}))
	defer server.Close()
	db := filepath.Join(t.TempDir(), "mirror.db")
	target := fixture(t)
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--ecosystem", "npm", "--source", "osv", "--osv-url", server.URL}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "proyecto") {
		t.Fatal(stderr.String())
	}
	for _, format := range []string{"md", "json"} {
		out.Reset()
		stderr.Reset()
		if err := run(context.Background(), []string{"scan", target, "--db", db, "--format", format}, &out, &stderr); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "OSV-TEST-1") {
			t.Fatal(out.String())
		}
		if format == "json" {
			var report map[string]json.RawMessage
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report["findings"] == nil || report["gaps"] == nil {
				t.Fatal(report)
			}
		}
	}
}
func TestEmptyMirrorAndOutput(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	target := fixture(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "empty.db")
	output := filepath.Join(dir, "report.md")
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"scan", target, "--db", db, "--out", output}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ecosystem not mirrored") || !strings.Contains(stderr.String(), `ejecuta "pim mirror update" primero`) {
		t.Fatalf("%s\n%s", data, stderr.String())
	}
	if err := run(context.Background(), []string{"scan", filepath.Join(dir, "missing"), "--db", db}, &out, &stderr); err == nil {
		t.Fatal("expected error")
	}
}

type channelWriter struct{ ch chan string }

func (w channelWriter) Write(p []byte) (int, error) { w.ch <- string(p); return len(p), nil }
func TestServeRefusesRemoteAddress(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	t.Setenv("PIM_ADDR", "0.0.0.0:0")
	for _, allow := range []string{"", "0", "true", "yes"} {
		t.Setenv("PIM_ALLOW_REMOTE", allow)
		var out bytes.Buffer
		err := run(context.Background(), []string{"serve"}, &out, io.Discard)
		if !errors.Is(err, api.ErrRemoteAddr) || out.Len() != 0 {
			t.Fatalf("PIM_ALLOW_REMOTE=%q: %v, printed %q; want ErrRemoteAddr and no URL", allow, err, out.String())
		}
	}
}

func TestServe(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	t.Setenv("PIM_ADDR", "127.0.0.1:0")
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve"}, channelWriter{addr}, io.Discard) }()
	var line string
	select {
	case line = <-addr:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	base, token, ok := strings.Cut(strings.TrimSpace(line), "/#token=")
	if !ok || len(token) != 64 {
		t.Fatalf("serve printed %q, want the URL with a 32-byte token", line)
	}
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	for auth, want := range map[string]int{"": http.StatusUnauthorized, "Bearer " + token: http.StatusOK} {
		req, err := http.NewRequest(http.MethodGet, base+"/api/scans", nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET /api/scans with %q = %s, want %d", auth, resp.Status, want)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}
func TestHelpAndUnknown(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	var out, stderr bytes.Buffer
	if err := run(context.Background(), nil, &out, &stderr); err != nil || !strings.Contains(out.String(), "scan") {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"unknown"}, &out, &stderr); err == nil {
		t.Fatal("expected error")
	}
}

func TestDataFilesNotInPackageDirectory(t *testing.T) {
	for _, name := range []string{"secret.key", "secrets.json", "pim.db"} {
		if _, err := os.Stat(name); err == nil {
			t.Errorf("unexpected data file in package directory: %s", name)
		} else if !os.IsNotExist(err) {
			t.Errorf("check %s: %v", name, err)
		}
	}
}

func TestVersionShowsDataPaths(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PIM_DATA_DIR", dir)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), dir) || !strings.Contains(out.String(), filepath.Join(dir, "secret.key")) {
		t.Fatalf("missing data paths: %s", out.String())
	}
}

func TestScanRejectsUNCTarget(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	var stdout, stderr bytes.Buffer
	err := scan(context.Background(), []string{`\\pim-test.invalid\share\project`}, &stdout, &stderr)
	if !errors.Is(err, scanrun.ErrNoTarget) {
		t.Fatalf("UNC target: %v", err)
	}
}
