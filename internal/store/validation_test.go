package store

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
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
	// Each is weaker than the one before, and must replace it anyway.
	for _, v := range []findings.Validation{
		{Result: findings.Confirmed, Check: "c", AuthorizedBy: "ana <a>", At: &at, Detail: "control: HTTP 200, marker present"},
		{Result: findings.Refuted, Check: "c"},
		{Result: findings.Inconclusive, Reason: "time_limit"},
	} {
		if kept, err := s.SaveValidation(ctx, "s", "b", v); err != nil || kept != nil {
			t.Fatal(kept, err)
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
		if _, err := s.SaveValidation(ctx, c.scan, c.finding, c.v); err == nil {
			t.Errorf("%s %s %+v: no error", c.scan, c.finding, c.v)
		}
	}
	if read("s") != before || strings.Contains(read("running"), "confirmed") {
		t.Error("a failed change was saved")
	}
}

// Only an inconclusive attempt with the image of a confirmed result is not saved.
func TestSaveValidationKeepsConfirmed(t *testing.T) {
	ctx := context.Background()
	s := openPom(t)
	if err := s.SaveProject(ctx, Project{ID: "p", Path: "/p"}); err != nil {
		t.Fatal(err)
	}
	one, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	at := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	later := at.Add(time.Hour)
	results := []findings.ValidationResult{findings.Confirmed, findings.Refuted, findings.Inconclusive}
	n := 0
	for _, before := range results {
		for _, after := range results {
			for _, images := range [][2]string{{one, one}, {one, other}, {"", ""}, {one, ""}, {"", one}} {
				n++
				id := fmt.Sprintf("s%d", n)
				// The spaces show whether the stored bytes were touched.
				old := findings.Validation{Result: before, ImageDigest: images[0], At: &at, Detail: "old"}
				v := findings.Validation{Result: after, ImageDigest: images[1], At: &later, Detail: "new"}
				for _, x := range []*findings.Validation{&old, &v} {
					if x.Result == findings.Inconclusive {
						x.Reason = "time_limit"
					}
				}
				oldRaw, err := json.Marshal(old)
				if err != nil {
					t.Fatal(err)
				}
				newRaw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				document := func(validation string) string {
					return storedStart + storedTarget + `, "validation" : ` + validation + " }" + storedEnd
				}
				original := document(strings.Replace(string(oldRaw), ":", " : ", 1))
				if err := s.CreateScan(ctx, ScanRecord{ID: id, ProjectID: "p", Status: ScanCompleted, Result: []byte(original)}); err != nil {
					t.Fatal(err)
				}
				kept, err := s.SaveValidation(ctx, id, "b", v)
				if err != nil {
					t.Fatal(err)
				}
				want := document(string(newRaw))
				if before == findings.Confirmed && after == findings.Inconclusive && images == [2]string{one, one} {
					want = original
					if kept == nil || !reflect.DeepEqual(*kept, old) {
						t.Errorf("kept = %+v, want %+v", kept, old)
					}
				} else if kept != nil {
					t.Errorf("%s then %s, images %q: kept %+v", before, after, images, kept)
				}
				r, ok, err := s.Scan(ctx, id)
				if err != nil || !ok || string(r.Result) != want {
					t.Errorf("%s then %s, images %q: result =\n%s\nwant\n%s (%v)", before, after, images, r.Result, want, err)
				}
			}
		}
	}
}
