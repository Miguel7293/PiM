package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/pom/runner"
	"github.com/Miguel7293/PiM/internal/scanrun"
)

// With the embedded catalog a fully authorized finding gets a clear answer, and
// the engine is not even looked for.
func TestPomRunWithEmptyCatalog(t *testing.T) {
	data := t.TempDir()
	t.Setenv("PIM_DATA_DIR", data)
	db := filepath.Join(t.TempDir(), "pim.db")
	target, id := savedScan(t, db)
	resolved, err := scanrun.ResolveTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	image := "sha256:" + strings.Repeat("a", 64)
	pom := func(input string, args ...string) (string, error) {
		var out bytes.Buffer
		err := pomCommand(context.Background(), append(args, "--db", db), strings.NewReader(input), &out, io.Discard, true)
		return out.String(), err
	}
	for _, args := range [][]string{
		{"enable", target, "--by", "ana"},
		{"authorize", target, "--image", image, "--finding", id, "--route", "/x", "--by", "ana"},
	} {
		if out, err := pom(filepath.Base(resolved)+"\n", args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	t.Setenv("PATH", "")
	log, err := pom("", "log")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"run", target, "--image", image, "--finding", id, "--route", "/x", "--manifest", "/app/node_modules/example/package.json"}
	out, err := pom("", args...)
	if err == nil || !strings.Contains(err.Error(), "no hay ninguna comprobacion disponible") || out != "" {
		t.Errorf("run: %v\n%s", err, out)
	}
	if again, err := pom("", "log"); err != nil || again != log {
		t.Errorf("the log changed: %v\n%s", err, again)
	}
	if _, err := os.Stat(filepath.Join(data, "pom")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sandbox was opened: %v", err)
	}
	if _, err := pom("", "run", target, "--image", "app:latest", "--finding", id, "--route", "/x"); err == nil || !strings.Contains(err.Error(), "una etiqueta no vale") {
		t.Errorf("tag: %v", err)
	}
	if _, err := pom("", "stop"); err == nil || !strings.Contains(err.Error(), "docker") {
		t.Errorf("stop without docker: %v", err)
	}
}

func TestPomClientRefusesOutsideItsContainer(t *testing.T) {
	if err := run(context.Background(), []string{pomClientCommand}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "time limit") {
		t.Errorf("err = %v", err)
	}
}

func TestPomRunMessages(t *testing.T) {
	failed := errors.New("failed")
	for want, err := range map[string]error{
		"no hay resultado":  runner.ErrStopped,
		"--port":            &runner.PortError{Declared: []int{1, 2}},
		"--client-image":    &runner.ImageError{Client: true, Err: failed},
		"docker image":      &runner.ImageError{Err: failed},
		"pim pom stop abc":  &runner.CleanupError{Run: "abc", Err: failed},
		"no esta activado":  &authz.DeniedError{Reason: authz.NotEnabled, Err: failed},
		"ya termino":        runner.ErrUnknownRun,
		"node_modules/PAQU": runner.ErrManifest,
	} {
		got := pomRunError(errors.Join(err, failed))
		if got == nil || !strings.Contains(got.Error(), want) || !strings.Contains(got.Error(), "\nfailed") {
			t.Errorf("%v = %v, want %q", err, got, want)
		}
	}
	if pomRunError(nil) != nil {
		t.Error("nil is an error")
	}
	for v, want := range map[findings.Validation]string{
		{Result: findings.Confirmed}:                                              "CONFIRMADO",
		{Result: findings.Refuted}:                                                `No significa "seguro"`,
		{Result: findings.Inconclusive, Reason: runner.ReasonCopyNotReady}:        "revisa el puerto",
		{Result: findings.Inconclusive, Reason: checks.ReasonCheckRepeatsControl}: "como una cache",
		{Result: findings.Inconclusive, Reason: "new_code"}:                       "new_code",
	} {
		var out bytes.Buffer
		pomPrintValidation(&out, v)
		if !strings.Contains(out.String(), want) {
			t.Errorf("%+v = %s", v, out.String())
		}
	}
	at := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	for want, v := range map[string]findings.Validation{
		"CONFIRMADO del 2026-12-20T01:02:03Z.": {Result: findings.Confirmed, At: &at},
		"CONFIRMADO. Este":                     {Result: findings.Confirmed},
	} {
		var out bytes.Buffer
		pomPrintKept(&out, v)
		if !strings.Contains(out.String(), "se conserva el resultado anterior") || !strings.Contains(out.String(), want) {
			t.Errorf("kept = %s, want %q", out.String(), want)
		}
	}
}
