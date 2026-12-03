package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/secrets"
)

func TestSecretsCommands(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	dir := t.TempDir()
	var out, stderr bytes.Buffer
	value := "sensitive-test-value"
	for _, args := range [][]string{{"set", "TEST_KEY", "--dir", dir}, {"list", "--dir", dir}, {"rotate", "--dir", dir}, {"keypath", "--dir", dir}, {"delete", "--dir", dir, "TEST_KEY"}} {
		if err := secretsCommand(args, strings.NewReader(value+"\n"), &out, &stderr); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(out.String(), "TEST_KEY") || strings.Contains(out.String()+stderr.String(), value) {
		t.Fatalf("unexpected output: %s %s", out.String(), stderr.String())
	}
	s, err := secrets.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Names()) != 0 {
		t.Fatal("secret not deleted")
	}
}

func TestScanLanguage(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	t.Setenv("PIM_MODELS", "")
	db := filepath.Join(t.TempDir(), "pim.db")
	for _, format := range []string{"md", "json"} {
		var out, stderr bytes.Buffer
		err := run(context.Background(), []string{"scan", fixture(t), "--db", db, "--lang", "en", "--format", format}, &out, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		expected := "Executive summary"
		if format == "json" {
			expected = `"language": "en"`
		}
		if !strings.Contains(strings.ToLower(out.String()), strings.ToLower(expected)) {
			t.Fatalf("missing %q: %s", expected, out.String())
		}
	}
	err := run(context.Background(), []string{"scan", "unused", "--lang", "fr"}, io.Discard, io.Discard)
	if !errors.Is(err, errUsage) {
		t.Fatalf("expected usage error: %v", err)
	}
}

func TestMirrorUsesStoredNVDKey(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	dir := t.TempDir()
	t.Setenv("PIM_DATA_DIR", dir)
	t.Setenv("NVD_API_KEY", "environment-key")
	s, err := secrets.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Set("NVD_API_KEY", "stored-key"); err != nil {
		t.Fatal(err)
	}
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Header.Get("apiKey") != "stored-key" {
			t.Error("wrong NVD key")
		}
		fmt.Fprint(w, `{"startIndex":0,"totalResults":0,"vulnerabilities":[]}`)
	}))
	defer server.Close()
	err = run(context.Background(), []string{"mirror", "update", "--db", filepath.Join(dir, "db"), "--source", "nvd", "--nvd-url", server.URL}, io.Discard, io.Discard)
	if err != nil || !called {
		t.Fatalf("mirror: %v, called %v", err, called)
	}
	if err = os.Remove(s.KeyPath()); err != nil {
		t.Fatal(err)
	}
	err = run(context.Background(), []string{"mirror", "update", "--db", filepath.Join(dir, "db"), "--source", "nvd", "--nvd-url", server.URL}, io.Discard, io.Discard)
	if !errors.Is(err, secrets.ErrKeyMissing) {
		t.Fatalf("missing key: %v", err)
	}
}
