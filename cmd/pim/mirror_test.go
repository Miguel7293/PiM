package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Miguel7293/PiM/internal/sources"
)

// osvServer serves an empty OSV archive for every ecosystem and records the
// requested paths.
func osvServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var archive bytes.Buffer
	if err := zip.NewWriter(&archive).Close(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Write(archive.Bytes())
	}))
	t.Cleanup(server.Close)
	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

func TestMirrorOSVDownloadsEveryEcosystemByDefault(t *testing.T) {
	server, requested := osvServer(t)
	db := filepath.Join(t.TempDir(), "mirror.db")
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--source", "osv", "--osv-url", server.URL}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, eco := range sources.Ecosystems {
		want = append(want, "/"+eco+"/all.zip")
	}
	if got := requested(); !reflect.DeepEqual(got, want) {
		t.Fatalf("requested %v, want %v", got, want)
	}
}

func TestMirrorOSVSingleEcosystem(t *testing.T) {
	server, requested := osvServer(t)
	db := filepath.Join(t.TempDir(), "mirror.db")
	var out, stderr bytes.Buffer
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--source", "osv", "--ecosystem", "PyPI", "--osv-url", server.URL}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if got := requested(); !reflect.DeepEqual(got, []string{"/PyPI/all.zip"}) {
		t.Fatalf("requested %v", got)
	}
	if err := run(context.Background(), []string{"mirror", "update", "--db", db, "--source", "osv", "--ecosystem", "RubyGems", "--osv-url", server.URL}, &out, &stderr); err == nil {
		t.Fatal("unknown ecosystem accepted")
	}
}

func TestMirrorHelpListsEcosystemSizes(t *testing.T) {
	var out, stderr bytes.Buffer
	_ = run(context.Background(), []string{"mirror", "update", "-h"}, &out, &stderr)
	for _, eco := range sources.Ecosystems {
		if !strings.Contains(stderr.String(), eco+" ~") {
			t.Errorf("help does not size %s:\n%s", eco, stderr.String())
		}
	}
}
