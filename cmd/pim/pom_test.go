package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/store"
)

// savedScan runs a real scan through the local API, with its authorization
// box ticked, and returns the project folder and the ID of its finding.
func savedScan(t *testing.T, db string) (target, findingID string) {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.ReplaceOSV(ctx, "npm", func(emit func(store.Vuln) error) error {
		return emit(store.Vuln{ID: "OSV-TEST-1", Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "example"}, Versions: []string{"1.0.0"}}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	target = fixture(t)
	if err := os.WriteFile(filepath.Join(target, "a.js"), []byte("require('example')"), 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := scans.New(scans.Options{Store: s})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	body, err := json.Marshal(map[string]any{"target": target, "authorized": true})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/scans", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	service.Handler().ServeHTTP(response, request)
	if response.Code/100 != 2 {
		t.Fatalf("submit: %d %s", response.Code, response.Body)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		records, err := s.Scans(ctx, store.ScanQuery{WithResult: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(records) == 0 || records[0].Status == store.ScanQueued || records[0].Status == store.ScanRunning {
			continue
		}
		var result struct {
			Findings struct {
				Findings []struct{ ID string }
			}
		}
		if err := json.Unmarshal(records[0].Result, &result); err != nil || len(result.Findings.Findings) != 1 {
			t.Fatalf("scan %s %s: %v", records[0].Status, records[0].Error, err)
		}
		return target, result.Findings.Findings[0].ID
	}
	t.Fatal("the scan did not finish")
	return "", ""
}

func TestPomCommands(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	db := filepath.Join(t.TempDir(), "pim.db")
	target, id := savedScan(t, db)
	resolved, err := scanrun.ResolveTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(resolved)
	pom := func(input string, interactive bool, args ...string) (string, error) {
		var out bytes.Buffer
		err := pomCommand(context.Background(), append(args, "--db", db), strings.NewReader(input), &out, io.Discard, interactive)
		return out.String(), err
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	authorize := []string{"authorize", target, "--image", digest, "--finding", id, "--route", "/api/x", "--by", "ana"}
	fails := func(want string, input string, interactive bool, args ...string) {
		t.Helper()
		if out, err := pom(input, interactive, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: %v, want %q\n%s", args, err, want, out)
		}
	}
	works := func(want string, input string, args ...string) string {
		t.Helper()
		out, err := pom(input, true, args...)
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("%v: %v, want %q\n%s", args, err, want, out)
		}
		return out
	}

	works("PoM: desactivado", "", "status", target)
	// The authorized scan does not authorize PoM.
	fails("no esta activado", "", true, authorize...)
	fails("terminal interactiva", name+"\n", false, "enable", target, "--by", "ana")
	fails("no coincide", "si\n", true, "enable", target, "--by", "ana")
	fails("no coincide", "", true, "enable", target, "--by", "ana")
	works("PoM: desactivado", "", "status", target)
	if out := works("Ley 30096", name+"\r\n", "enable", target, "--by", "ana"); !strings.Contains(out, "PoM activado") {
		t.Fatal(out)
	}
	works("Law 30096", name, "enable", target, "--lang", "en", "--by", "ana")
	fails("una etiqueta no vale", "", true, "authorize", target, "--image", "app:latest", "--finding", id, "--route", "/")
	fails("solo un camino", "", true, "authorize", target, "--image", digest, "--finding", id, "--route", "http://10.0.0.1/")
	fails("168h", "", true, append(authorize, "--ttl", "169h")...)
	out := works("(vigente)", "", authorize...)
	match := regexp.MustCompile(`autorizacion ([0-9a-f]{16}) `).FindStringSubmatch(out)
	if match == nil {
		t.Fatal(out)
	}
	works(match[1], "", "status", target)
	works("anulada.\n"+pomStillRunning, "", "revoke", target, match[1])
	works("sin autorizaciones", "", "status", target)
	works("(vigente)", "", authorize...)
	works("anuladas.\n"+pomStillRunning, "", "disable", target)
	works("sin autorizaciones", "", "status", target)
	out = works("cadena correcta: 13 entradas", "", "log")
	for _, want := range []string{"not_interactive", "confirmation_mismatch", "invalid_route", "no impedirlos"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "10.0.0.1") {
		t.Error("the refused URL was logged")
	}

	// Permissions of a deleted folder can still be withdrawn.
	works("PoM activado", name+"\n", "enable", target)
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	if resolved == filepath.Clean(target) {
		works("desactivado", "", "disable", target)
	}

	connection, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Exec("DROP TRIGGER pom_log_no_update; UPDATE pom_log SET actor=char(27)||'[2J' WHERE seq=2"); err != nil {
		t.Fatal(err)
	}
	out, err = pom("", true, "log")
	if !errors.Is(err, store.ErrPomLogBroken) || !strings.Contains(out, "ROTA") {
		t.Fatalf("broken log: %v\n%s", err, out)
	}
	if strings.Contains(out, "\x1b") {
		t.Error("the log printed a terminal escape")
	}
	fails("roto", "", true, "status", target)
}

func TestPomUsage(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	var out bytes.Buffer
	if err := run(context.Background(), []string{"help"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "catalogo de comprobaciones esta vacio") || strings.Contains(out.String(), "aun no ejecuta nada") {
		t.Fatalf("help: %v %s", err, out.String())
	}
	out.Reset()
	if err := run(context.Background(), []string{"pom", "help"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "catalogo de comprobaciones esta vacio") || strings.Contains(out.String(), "aun no ejecuta nada") {
		t.Fatalf("pom help: %v %s", err, out.String())
	}
	for _, args := range [][]string{{}, {"run"}, {"enable"}, {"enable", "a", "b"}, {"enable", "a", "--yes"}, {"enable", "a", "--lang", "fr"}, {"revoke", "a"}, {"status", "a", "--by", "x"}, {"authorize", "a", "--url", "http://x"},
		{"run", "a", "--url", "http://x"}, {"run", "a", "--catalog", "x.json"}, {"run", "a", "--by", "x"}, {"stop", "a", "b"}} {
		if err := pomCommand(context.Background(), args, strings.NewReader(""), io.Discard, io.Discard, true); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestReadLineStopsWithContext(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readLine(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Files, pipes and the null device are not a person.
func TestAtTerminal(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if atTerminal(null, null) || atTerminal(r, w) || atTerminal(null, io.Discard) {
		t.Fatal("not a terminal")
	}
}
