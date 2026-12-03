package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/secrets"
)

func TestPipelineScanAndOllama(t *testing.T) {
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
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/all.zip":
			w.Write(archive.Bytes())
		case "/nvd":
			io.WriteString(w, `{"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/test"}}]},"weaknesses":[{"description":[{"value":"CWE-287"},{"value":"CWE-494"},{"value":"CWE-400"}]}]}}]}`)
		case "/api/chat":
			calls++
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"message":{"content":"{\"verdict\":\"likely\",\"reason\":\"Evidence supports the finding.\"}"}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	db := filepath.Join(t.TempDir(), "mirror.db")
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--ecosystem", "npm", "--source", "osv,nvd", "--osv-url", server.URL, "--nvd-url", server.URL + "/nvd"}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "models.json")
	config := fmt.Sprintf(`{"models":{"local":{"provider":"ollama","model":"test","base_url":%q}},"agents":{"default":["local"]}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, model := range []bool{false, true} {
		t.Run(fmt.Sprint(model), func(t *testing.T) {
			out.Reset()
			stderr.Reset()
			args := []string{"scan", fixture(t), "--db", db, "--format", "json"}
			if model {
				args = append(args, "--models", cfg)
			}
			if err := run(context.Background(), args, &out, &stderr); err != nil {
				t.Fatal(err)
			}
			var report struct {
				Findings []findings.Finding     `json:"findings"`
				Paths    []graph.AttackPath     `json:"paths"`
				Coverage *orchestrator.Coverage `json:"coverage"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Findings) != 1 || report.Findings[0].Severity != findings.Critical || report.Findings[0].Status != findings.Supported || len(report.Paths) == 0 || report.Coverage == nil {
				t.Fatalf("report: %s", out.String())
			}
			modelEvidence := false
			for _, e := range report.Findings[0].Evidence {
				if e.Kind == findings.Model && e.Source == "model" {
					modelEvidence = true
				}
			}
			if modelEvidence != model {
				t.Fatalf("model evidence: %v", modelEvidence)
			}
		})
	}
	if calls == 0 {
		t.Fatal("model was not called")
	}
}

func TestScanModelConfigurationErrors(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	target := fixture(t)
	db := filepath.Join(t.TempDir(), "mirror.db")
	config := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(config, []byte(`{"models":{"key":"secret-value"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIM_MODELS", config)
	var out, stderr bytes.Buffer
	err := run(context.Background(), []string{"scan", target, "--db", db}, &out, &stderr)
	if err == nil || strings.Contains(err.Error(), "secret-value") || strings.Contains(stderr.String(), "secret-value") {
		t.Fatalf("error %v; stderr %s", err, stderr.String())
	}
}

func TestPipelineScanWithStoredAnthropicKey(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	dir := t.TempDir()
	t.Setenv("PIM_DATA_DIR", dir)
	t.Setenv("PIM_TEST_KEY", "")
	store, err := secrets.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("PIM_TEST_KEY", "stored-key"); err != nil {
		t.Fatal(err)
	}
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
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/all.zip":
			w.Write(archive.Bytes())
		case "/nvd":
			io.WriteString(w, `{"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-1234","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/test"}}]},"weaknesses":[{"description":[{"value":"CWE-287"},{"value":"CWE-494"},{"value":"CWE-400"}]}]}}]}`)
		case "/v1/messages":
			if r.Header.Get("x-api-key") != "stored-key" {
				t.Error("wrong API key")
				http.Error(w, "unauthorized", 401)
				return
			}
			calls++
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"content":[{"type":"text","text":"{\"verdict\":\"likely\",\"reason\":\"Evidence supports the finding.\"}"}]}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	db := filepath.Join(t.TempDir(), "mirror.db")
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--ecosystem", "npm", "--source", "osv,nvd", "--osv-url", server.URL, "--nvd-url", server.URL + "/nvd"}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "models.json")
	config := fmt.Sprintf(`{"models":{"local":{"provider":"anthropic","model":"test","key_env":"PIM_TEST_KEY","base_url":%q}},"agents":{"default":["local"]}}`, server.URL)
	if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, model := range []bool{false, true} {
		t.Run(fmt.Sprint(model), func(t *testing.T) {
			out.Reset()
			stderr.Reset()
			args := []string{"scan", fixture(t), "--db", db, "--format", "json"}
			if model {
				args = append(args, "--models", cfg)
			}
			if err := run(context.Background(), args, &out, &stderr); err != nil {
				t.Fatal(err)
			}
			var report struct {
				Findings []findings.Finding     `json:"findings"`
				Paths    []graph.AttackPath     `json:"paths"`
				Coverage *orchestrator.Coverage `json:"coverage"`
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Findings) != 1 || report.Findings[0].Severity != findings.Critical || report.Findings[0].Status != findings.Supported || len(report.Paths) == 0 || report.Coverage == nil {
				t.Fatalf("report: %s", out.String())
			}
			modelEvidence := false
			for _, e := range report.Findings[0].Evidence {
				if e.Kind == findings.Model && e.Source == "model" {
					modelEvidence = true
				}
			}
			if modelEvidence != model {
				t.Fatalf("model evidence: %v", modelEvidence)
			}
		})
	}
	if calls == 0 {
		t.Fatal("model was not called")
	}
}
