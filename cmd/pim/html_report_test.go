package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func TestScanHTMLReport(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	target := fixture(t)
	db := filepath.Join(t.TempDir(), "pim.db")
	for _, output := range []string{"", filepath.Join(t.TempDir(), "report.html")} {
		var stdout, stderr bytes.Buffer
		args := []string{"scan", target, "--db", db, "--format", "html", "--lang", "en"}
		if output != "" {
			args = append(args, "--out", output)
		}
		if err := run(context.Background(), args, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		report := stdout.String()
		if output != "" {
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			report = string(data)
			if stdout.Len() != 0 || strings.Contains(stderr.String(), "HTML se escribe en stdout") {
				t.Fatal("unexpected stdout warning or output")
			}
		} else if !strings.Contains(stderr.String(), "HTML se escribe en stdout") {
			t.Fatal("missing stdout warning")
		}
		if !strings.Contains(report, `lang="en"`) {
			t.Fatal("missing English HTML language")
		}
	}
}

func TestAPIHTMLReport(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	db, err := store.Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc, err := scans.New(scans.Options{Store: db, Execute: func(context.Context, *orchestrator.Scan, models.Model, orchestrator.Sink) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	body, err := json.Marshal(map[string]any{"target": fixture(t), "authorized": true})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/scans", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	svc.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", response.Code, response.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		record, ok, err := db.Scan(context.Background(), created.ID)
		if err != nil || !ok {
			t.Fatalf("scan: %v", err)
		}
		if record.Status == store.ScanCompleted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan status: %s", record.Status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, tc := range []struct {
		query  string
		status int
	}{{"format=html&lang=en", http.StatusOK}, {"format=invalid", http.StatusBadRequest}} {
		response = httptest.NewRecorder()
		svc.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/scans/"+created.ID+"/report?"+tc.query, nil))
		if response.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.query, response.Code, response.Body.String())
		}
		if tc.status == http.StatusOK {
			if got := response.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("content type: %s", got)
			}
			if got := response.Header().Get("Content-Disposition"); got != `attachment; filename="pim-report-`+created.ID+`.html"` {
				t.Fatalf("disposition: %s", got)
			}
			if !strings.Contains(response.Body.String(), `lang="en"`) {
				t.Fatal("missing English HTML language")
			}
		}
	}
}
