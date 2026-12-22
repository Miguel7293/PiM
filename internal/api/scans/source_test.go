package scans

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/store"
)

// The real pipeline reads the code unless "source" is false.
func TestCreateSourceOption(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "pim.db"))
	if err := s.ReplaceOSV(context.Background(), "npm", func(emit func(store.Vuln) error) error {
		return emit(store.Vuln{ID: "OSV-TEST-1", Affected: []store.Affected{{
			Package: store.Package{Ecosystem: "npm", Name: "example"}, Versions: []string{"1.0.0"}}}})
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","dependencies":{"example":"1.0.0"}}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{` +
			`"":{"name":"app","version":"1.0.0","dependencies":{"example":"1.0.0"}},"node_modules/example":{"version":"1.0.0"}}}`,
		"index.js": "require('example').run()\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	svc := newService(t, s, nil)
	post := func(extra string) *httptest.ResponseRecorder {
		t.Helper()
		target, err := json.Marshal(dir)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(fmt.Sprintf(`{"target":%s,"authorized":true%s}`, target, extra)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		svc.Handler().ServeHTTP(rec, req)
		return rec
	}

	for extra, want := range map[string]findings.Usage{
		"":                {State: findings.PackageUsed},
		`,"source":true`:  {State: findings.PackageUsed},
		`,"source":null`:  {State: findings.PackageUsed},
		`,"source":false`: {State: findings.UsageUnknown, Reason: "source_disabled"},
	} {
		rec := post(extra)
		var created struct{ ID string }
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || rec.Code != http.StatusAccepted {
			t.Fatalf("%q: %d %s", extra, rec.Code, rec.Body)
		}
		result, err := decodeStored(waitStatus(t, s, created.ID, store.ScanCompleted).Result)
		if err != nil {
			t.Fatal(err)
		}
		fs := result.Findings.Findings
		if len(fs) != 1 || fs[0].Usage == nil || fs[0].Usage.State != want.State || fs[0].Usage.Reason != want.Reason {
			t.Errorf("%q: findings = %+v, want usage %+v", extra, fs, want)
		}
	}
	if rec := post(`,"source":"no"`); rec.Code != http.StatusBadRequest {
		t.Errorf("source as text: %d %s", rec.Code, rec.Body)
	}
}
