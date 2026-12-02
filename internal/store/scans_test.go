package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestScansPersistAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "pim.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	project := Project{ID: "p1", Path: "/work/demo", Name: "demo", CreatedAt: base}
	if err := s.SaveProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	project.Ecosystem = "npm"
	if err := s.SaveProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	project.Ecosystem = ""
	if err := s.SaveProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"done", "running", "queued"} {
		r := ScanRecord{ID: id, ProjectID: "p1", Target: "/work/demo", Scope: "s", AIMode: "none", CreatedAt: base.Add(time.Duration(i) * time.Second)}
		if err := s.CreateScan(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"done", "running"} {
		if err := s.StartScan(ctx, id, base.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.StartScan(ctx, "done", base); err == nil {
		t.Fatal("started a running scan twice")
	}
	finished := ScanRecord{ID: "done", Status: ScanCompleted, FinishedAt: base.Add(2 * time.Minute), Summary: []byte(`{"findings":1}`), Result: []byte(`{"id":"done"}`), Events: []byte(`[]`)}
	if err := s.FinishScan(ctx, finished); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishScan(ctx, finished); err == nil {
		t.Fatal("finished a scan twice")
	}
	if err := s.FinishScan(ctx, ScanRecord{ID: "running", Status: ScanRunning}); err == nil {
		t.Fatal("accepted a non-final status")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n, err := s.FailInterrupted(ctx, base.Add(time.Hour), "interrupted")
	if err != nil || n != 2 {
		t.Fatalf("FailInterrupted = %d, %v; want 2", n, err)
	}
	got, ok, err := s.Scan(ctx, "done")
	if err != nil || !ok {
		t.Fatalf("Scan(done) = %v, %v", ok, err)
	}
	if got.Status != ScanCompleted || string(got.Result) != `{"id":"done"}` || string(got.Summary) != `{"findings":1}` ||
		!got.StartedAt.Equal(base.Add(time.Minute)) || !got.FinishedAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("completed scan = %+v", got)
	}
	for _, id := range []string{"running", "queued"} {
		got, _, err := s.Scan(ctx, id)
		if err != nil || got.Status != ScanFailed || got.Error != "interrupted" {
			t.Fatalf("%s after restart = %+v, %v", id, got, err)
		}
	}
	if _, ok, err := s.Scan(ctx, "missing"); ok || err != nil {
		t.Fatalf("missing scan = %v, %v", ok, err)
	}

	list, err := s.Scans(ctx, ScanQuery{Limit: 2})
	if err != nil || len(list) != 2 || list[0].ID != "queued" || list[1].ID != "running" || list[0].Result != nil {
		t.Fatalf("first page = %+v, %v", list, err)
	}
	list, err = s.Scans(ctx, ScanQuery{Limit: 2, Offset: 2, ProjectID: "p1", Status: ScanCompleted, WithResult: true})
	if err != nil || len(list) != 0 {
		t.Fatalf("filtered offset page = %+v, %v", list, err)
	}
	list, err = s.Scans(ctx, ScanQuery{ProjectID: "p1", Status: ScanCompleted, WithResult: true})
	if err != nil || len(list) != 1 || string(list[0].Events) != `[]` {
		t.Fatalf("completed scans = %+v, %v", list, err)
	}

	p, ok, err := s.Project(ctx, "p1")
	if err != nil || !ok || p.Ecosystem != "npm" || !p.CreatedAt.Equal(base) {
		t.Fatalf("project = %+v, %v, %v", p, ok, err)
	}
	projects, err := s.Projects(ctx)
	if err != nil || len(projects) != 1 {
		t.Fatalf("projects = %+v, %v", projects, err)
	}
	if err := s.CreateScan(ctx, ScanRecord{ID: "orphan", ProjectID: "nope"}); err == nil {
		t.Fatal("created a scan for an unknown project")
	}
}

func TestMirrorUpdates(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	got, err := s.MirrorUpdates(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty store = %v, %v", got, err)
	}
	if err := replace(s, "npm", fixture("v1", "npm")); err != nil {
		t.Fatal(err)
	}
	if err := replaceKEV(s, KEVEntry{CVEID: "CVE-2025-0001"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNVDPage(ctx, nil, NVDSyncState{SyncedUntil: "2026-11-30T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	got, err = s.MirrorUpdates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got["osv"].IsZero() || got["kev"].IsZero() || !got["nvd"].Equal(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("updates = %v", got)
	}
	if _, ok := got["epss"]; ok {
		t.Fatal("EPSS was never mirrored")
	}
}
