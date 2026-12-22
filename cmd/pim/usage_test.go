package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/store"
)

func TestScanUsageSummary(t *testing.T) {
	t.Setenv("PIM_DATA_DIR", t.TempDir())
	db := filepath.Join(t.TempDir(), "mirror.db")
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	err = s.ReplaceOSV(context.Background(), "npm", func(emit func(store.Vuln) error) error {
		return emit(store.Vuln{ID: "OSV-TEST-1", Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "example"}, Versions: []string{"1.0.0"}}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	target := fixture(t)
	if err := os.WriteFile(filepath.Join(target, "a.js"), []byte("require('example')"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args            []string
		summary, report string
	}{
		{nil, "(1 hallazgos npm): function_used 0, package_used 1, via_dependency 0, not_found 0, unknown 0", `"a.js"`},
		{[]string{"--no-source"}, "package_used 0, via_dependency 0, not_found 0, unknown 1", `"source_disabled"`},
	} {
		var out, stderr bytes.Buffer
		if err := run(context.Background(), append([]string{"scan", target, "--db", db, "--format", "json"}, c.args...), &out, &stderr); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderr.String(), c.summary) || !strings.Contains(stderr.String(), `no significa "seguro"`) {
			t.Errorf("%v: stderr %s", c.args, stderr.String())
		}
		if !strings.Contains(out.String(), c.report) {
			t.Errorf("%v: report %s", c.args, out.String())
		}
	}
}
