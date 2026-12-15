package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// shortPath returns the 8.3 short name of path, skipping the test when the
// volume does not generate them.
func shortPath(t *testing.T, path string) string {
	t.Helper()
	long, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(long, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		t.Fatalf("GetShortPathName(%q): %d, %v", path, n, err)
	}
	short := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(short, path) {
		t.Skip("volume has no 8.3 short names")
	}
	return short
}

// TestScanAPIShortNameTarget is the CI failure of TestScanAPIFullFlow: the
// runner's temp dir is C:\Users\RUNNER~1\..., which EvalSymlinks expands.
func TestScanAPIShortNameTarget(t *testing.T) {
	c := newScanAPI(t, fixtureStore(t))
	target := shortPath(t, npmTarget(t))
	expanded, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	if expanded == target {
		t.Fatalf("EvalSymlinks kept the short name %q", target)
	}

	var created struct{ ID string }
	if err := json.Unmarshal(c.call("POST", "/api/scans", createBody(target, ""), http.StatusAccepted), &created); err != nil {
		t.Fatal(err)
	}
	resp, err := c.server.Client().Do(c.request("GET", "/api/scans/"+created.ID+"/events", ""))
	if err != nil {
		t.Fatal(err)
	}
	events := readSSE(t, resp.Body)
	resp.Body.Close()
	if last := events[len(events)-1]; last.data != `{"status":"completed"}` {
		t.Fatalf("end event = %+v", last)
	}

	var status struct{ Status, Target string }
	if err := json.Unmarshal(c.call("GET", "/api/scans/"+created.ID, "", http.StatusOK), &status); err != nil || status.Status != "completed" {
		t.Fatalf("status = %+v, %v", status, err)
	}
	assertResolved(t, status.Target, target)
	assertResolved(t, status.Target, expanded)
}
