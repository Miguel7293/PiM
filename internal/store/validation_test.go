package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
)

// The unusual spacing, order, numbers and unknown fields must survive.
const (
	storedStart = `{ "id":"s", "extra" : {"findings":[{"id":"b","validation":1}]},
 "findings": {"gaps":[],"findings":[`
	storedOther  = `{"id":"a","component_id":"c","vuln_id":"v","agent":"x","severity":"low","status":"candidate","score":{},"evidence":[{"kind":"advisory"}],"validation":{"result":"refuted"}}`
	storedTarget = `{"future":1.50,"id":"b","component_id":"c<","vuln_id":"v","agent":"x","severity":"high","status":"supported","score":{"priority":71.0},"evidence":[{"kind":"advisory"}]`
	storedEnd    = `], "z":"\u00e9"},"paths":null }`
)

func TestSaveValidation(t *testing.T) {
	ctx := context.Background()
	s := openPom(t)
	if err := s.SaveProject(ctx, Project{ID: "p", Path: "/p"}); err != nil {
		t.Fatal(err)
	}
	save := func(id string, status ScanStatus, result string) {
		t.Helper()
		if err := s.CreateScan(ctx, ScanRecord{ID: id, ProjectID: "p", Status: status, Summary: []byte("sum"), Events: []byte("ev"), Result: []byte(result)}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(id string) string {
		t.Helper()
		r, ok, err := s.Scan(ctx, id)
		if err != nil || !ok || string(r.Summary) != "sum" || string(r.Events) != "ev" {
			t.Fatalf("scan = %+v, %v, %v", r, ok, err)
		}
		return string(r.Result)
	}
	original := storedStart + storedOther + " , " + storedTarget + " }" + storedEnd
	save("s", ScanCompleted, original)
	save("other", ScanCompleted, original)
	at := time.Date(2026, 12, 21, 1, 2, 3, 0, time.UTC)
	// The second is weaker than the first, and must replace it anyway.
	for _, v := range []findings.Validation{
		{Result: findings.Confirmed, Check: "c", AuthorizedBy: "ana <a>", At: &at, Detail: "control: HTTP 200, marker present"},
		{Result: findings.Refuted, Check: "c"},
		{Result: findings.Inconclusive, Reason: "time_limit"},
	} {
		if err := s.SaveValidation(ctx, "s", "b", v); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		want := storedStart + storedOther + " , " + storedTarget + `,"validation":` + string(raw) + " }" + storedEnd
		if got := read("s"); got != want {
			t.Errorf("result =\n%s\nwant\n%s", got, want)
		}
	}
	if read("other") != original {
		t.Error("another scan changed")
	}

	before := read("s")
	good := findings.Validation{Result: findings.Confirmed}
	save("running", ScanRunning, original)
	save("repeated", ScanCompleted, storedStart+storedTarget+"},"+storedTarget+"}"+storedEnd)
	save("empty", ScanCompleted, "{}")
	save("broken", ScanCompleted, "{")
	for _, c := range []struct {
		scan, finding string
		v             findings.Validation
	}{
		{"s", "absent", good}, {"absent", "b", good}, {"running", "b", good}, {"repeated", "b", good}, {"empty", "b", good},
		{"broken", "b", good}, {"s", "b", findings.Validation{Result: "x"}}, {"s", "b", findings.Validation{Result: findings.Inconclusive}},
	} {
		if err := s.SaveValidation(ctx, c.scan, c.finding, c.v); err == nil {
			t.Errorf("%s %s %+v: no error", c.scan, c.finding, c.v)
		}
	}
	if read("s") != before || strings.Contains(read("running"), "confirmed") {
		t.Error("a failed change was saved")
	}
}
