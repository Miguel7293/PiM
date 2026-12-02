package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/store"
)

type fakeClock struct {
	now   time.Time
	waits []time.Duration
}

func (f *fakeClock) Now() time.Time { return f.now }
func (f *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	f.waits = append(f.waits, d)
	f.now = f.now.Add(d)
	return ctx.Err()
}
func TestResumeAndIncremental(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clock := &fakeClock{now: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	fail := true
	var indexes []string
	var windows []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		indexes = append(indexes, q.Get("startIndex"))
		if q.Get("resultsPerPage") != "2000" {
			t.Error("page size")
		}
		if q.Get("lastModStartDate") != "" {
			windows = append(windows, q.Get("lastModStartDate"))
			fmt.Fprint(w, `{"startIndex":0,"totalResults":0,"vulnerabilities":[]}`)
			return
		}
		if q.Get("startIndex") == "1" && fail {
			http.Error(w, "fail", 404)
			return
		}
		i := q.Get("startIndex")
		fmt.Fprintf(w, `{"startIndex":%s,"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2024-000%s","published":"p","lastModified":"m"}}]}`, i, i)
	}))
	defer server.Close()
	c := Client{URL: server.URL, Clock: clock}
	if err = c.Ingest(context.Background(), s); err == nil {
		t.Fatal("expected failure")
	}
	fail = false
	if err = c.Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if strings.Join(indexes, ",") != "0,1,1,2" {
		t.Fatal(indexes)
	}
	for i := 0; i < 3; i++ {
		if _, ok, e := s.NVD(fmt.Sprintf("cve-2024-000%d", i)); e != nil || !ok {
			t.Fatal(i, ok, e)
		}
	}
	clock.now = clock.now.Add(250 * 24 * time.Hour)
	if err = c.Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(windows) != 3 {
		t.Fatal(windows)
	}
}
func TestMetricsAndRetries(t *testing.T) {
	var p response
	err := json.Unmarshal([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","metrics":{"cvssMetricV31":[{"source":"x","type":"Secondary","cvssData":{"baseScore":2}},{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9}}],"cvssMetricV30":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":1}}],"cvssMetricV40":[{"type":"Secondary","cvssData":{"baseScore":8}}]},"weaknesses":[{"description":[{"value":"CWE-79"},{"value":"NVD-CWE-Other"},{"value":"NVD-CWE-noinfo"}]}]}}]}`), &p)
	if err != nil {
		t.Fatal(err)
	}
	r := records(p)[0]
	if *r.CVSS3Score != 9 || *r.CVSS4Score != 8 || len(r.CWEIDs) != 1 {
		t.Fatal(r)
	}
	s, e := store.Open(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	clock := &fakeClock{now: time.Now()}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.WriteHeader([]int{429, 503}[calls-1])
			return
		}
		fmt.Fprint(w, `{"startIndex":0,"totalResults":0}`)
	}))
	defer server.Close()
	t.Setenv("NVD_API_KEY", "secret-key")
	c := Client{URL: server.URL, Clock: clock, MaxRetries: 2}
	if e = c.Ingest(context.Background(), s); e != nil || calls != 3 {
		t.Fatal(e, calls)
	}
	c.URL = "http://127.0.0.1:1"
	if e = c.Ingest(context.Background(), s); e == nil || strings.Contains(e.Error(), "secret-key") {
		t.Fatal(e)
	}
}
func TestRateLimit(t *testing.T) {
	t.Setenv("NVD_API_KEY", "")
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clock := &fakeClock{now: time.Now()}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resultsPerPage") != "2000" {
			t.Error("page size")
		}
		fmt.Fprintf(w, `{"startIndex":%d,"totalResults":6,"vulnerabilities":[{"cve":{"id":"CVE-2024-%04d"}}]}`, calls, calls)
		calls++
	}))
	defer server.Close()
	if err = (Client{URL: server.URL, Clock: clock}).Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if calls != 6 || len(clock.waits) != 1 || clock.waits[0] != 30*time.Second {
		t.Fatal(calls, clock.waits)
	}
}

func TestDefaultRetriesAndRetryAfter(t *testing.T) {
	t.Setenv("NVD_API_KEY", "")
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clock := &fakeClock{now: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1:
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.Header().Set("Retry-After", clock.Now().Add(15*time.Second).Format(http.TimeFormat))
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			fmt.Fprint(w, `{"startIndex":0,"totalResults":0}`)
		}
	}))
	defer server.Close()
	if err := (Client{URL: server.URL, Clock: clock}).Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(clock.waits) != 2 || clock.waits[0] != 10*time.Second || clock.waits[1] != 15*time.Second {
		t.Fatalf("calls=%d waits=%v", calls, clock.waits)
	}
}

func TestRetryErrorsAreDiagnosticAndSafe(t *testing.T) {
	t.Setenv("NVD_API_KEY", "secret-key")
	for _, tc := range []struct {
		name    string
		retries int
		status  int
		want    string
		calls   int
	}{
		{"default", 0, 503, "NVD HTTP 503 after 9 attempts", 9},
		{"disabled", -1, 403, "NVD HTTP 403 after 1 attempts", 1},
		{"non-retryable", 2, 404, "NVD HTTP 404 after 1 attempts", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			c := Client{URL: server.URL + "?token=secret-key", Clock: &fakeClock{now: time.Now()}, MaxRetries: tc.retries}
			err = c.Ingest(context.Background(), s)
			if err == nil || err.Error() != tc.want || strings.Contains(err.Error(), "secret-key") || calls != tc.calls {
				t.Fatalf("error=%v calls=%d", err, calls)
			}
		})
	}
}

func TestNetworkErrorIsSafe(t *testing.T) {
	t.Setenv("NVD_API_KEY", "secret-key")
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := Client{URL: "http://127.0.0.1:1/?token=secret-key", Clock: &fakeClock{now: time.Now()}, MaxRetries: -1}
	err = c.Ingest(context.Background(), s)
	if err == nil || err.Error() != "NVD network connection error after 1 attempts" || strings.Contains(err.Error(), "secret-key") {
		t.Fatal(err)
	}
}

func TestInterruptedResponses(t *testing.T) {
	t.Setenv("NVD_API_KEY", "secret-key")
	for _, tc := range []struct {
		name, body, want string
		cut              bool
		succeed          bool
		calls            int
	}{
		{name: "connection cut then success", body: `{"startIndex":0`, cut: true, succeed: true, calls: 3},
		{name: "truncated JSON then success", body: `{"startIndex":0`, succeed: true, calls: 3},
		{name: "read failure exhausted", body: `{"startIndex":0`, cut: true, want: "NVD read body failed after 3 attempts", calls: 3},
		{name: "decode failure exhausted", body: `{"startIndex":0`, want: "NVD decode failed after 3 attempts", calls: 3},
		{name: "invalid JSON", body: `{"startIndex":!}`, want: "NVD decode failed after 1 attempts", calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if tc.succeed && calls == 3 {
					fmt.Fprint(w, `{"startIndex":0,"totalResults":0}`)
					return
				}
				if tc.cut {
					w.Header().Set("Content-Length", "100")
				}
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			clock := &fakeClock{now: time.Now()}
			err = (Client{URL: server.URL + "?token=secret-key", Clock: clock, MaxRetries: 2}).Ingest(context.Background(), s)
			if (err == nil) != (tc.want == "") || (err != nil && err.Error() != tc.want) || calls != tc.calls {
				t.Fatalf("error=%v calls=%d", err, calls)
			}
			if len(clock.waits) != tc.calls-1 {
				t.Fatalf("waits=%v", clock.waits)
			}
			for i, wait := range clock.waits {
				if wait != time.Second*time.Duration(1<<i) {
					t.Fatalf("waits=%v", clock.waits)
				}
			}
		})
	}
}
