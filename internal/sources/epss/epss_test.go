package epss

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/store"
)

const preamble = "#model_version:v2025.03.14,score_date:2026-11-30T12:55:00Z\n"
const validCSV = preamble + "cve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\ncve-2023-0001,0.00043,0.12\n"

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func serve(t *testing.T, status int, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func openStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestIngest(t *testing.T) {
	s := openStore(t)
	if err := (Client{URL: serve(t, 200, gz(t, validCSV))}).Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.EPSS("CVE-2021-44228")
	want := store.EPSSScore{CVEID: "CVE-2021-44228", Score: 0.94358, Percentile: 0.99957, ScoreDate: "2026-11-30"}
	if err != nil || !ok || got != want {
		t.Fatalf("present: %+v %v %v", got, ok, err)
	}
	if _, ok, err = s.EPSS("CVE-2023-0001"); !ok || err != nil {
		t.Fatalf("normalized: %v %v", ok, err)
	}
	if _, ok, err = s.EPSS("CVE-2020-0001"); ok || err != nil {
		t.Fatalf("absent: %v %v", ok, err)
	}

	header := preamble + "cve,epss,percentile\n"
	var big strings.Builder
	big.WriteString(header)
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&big, "CVE-2024-%05d,0.5,0.5\n", i)
	}
	bomb := gz(t, big.String())
	failures := map[string]Client{
		"http status":       {URL: serve(t, 404, gz(t, validCSV))},
		"not gzip":          {URL: serve(t, 200, []byte(validCSV))},
		"truncated gzip":    {URL: serve(t, 200, gz(t, validCSV)[:40])},
		"no preamble":       {URL: serve(t, 200, gz(t, "cve,epss,percentile\nCVE-2021-44228,0.1,0.1\n"))},
		"bad score_date":    {URL: serve(t, 200, gz(t, "#model_version:v1,score_date:soon\ncve,epss,percentile\n"))},
		"bad header":        {URL: serve(t, 200, gz(t, preamble+"id,score,pct\nCVE-2021-44228,0.1,0.1\n"))},
		"no rows":           {URL: serve(t, 200, gz(t, header))},
		"score above 1":     {URL: serve(t, 200, gz(t, header+"CVE-2024-0001,0.1,0.1\nCVE-2024-0002,1.2,0.1\n"))},
		"negative pct":      {URL: serve(t, 200, gz(t, header+"CVE-2024-0001,0.1,-0.1\n"))},
		"not a number":      {URL: serve(t, 200, gz(t, header+"CVE-2024-0001,NaN,0.1\n"))},
		"malformed cve":     {URL: serve(t, 200, gz(t, header+"CVE-2024-0001,0.1,0.1\nCVE-24,0.1,0.1\n"))},
		"wrong field count": {URL: serve(t, 200, gz(t, header+"CVE-2024-0001,0.1\n"))},
		"download limit":    {URL: serve(t, 200, bomb), MaxDownloadBytes: int64(len(bomb)) - 1},
		"decompressed":      {URL: serve(t, 200, bomb), MaxDecompressedBytes: int64(big.Len()) - 1},
	}
	for name, c := range failures {
		if err := c.Ingest(context.Background(), s); err == nil {
			t.Errorf("%s: expected error", name)
		}
		if got, ok, _ := s.EPSS("CVE-2021-44228"); !ok || got != want {
			t.Fatalf("%s: previous snapshot lost", name)
		}
		if _, ok, _ := s.EPSS("CVE-2024-0001"); ok {
			t.Fatalf("%s: partial snapshot stored", name)
		}
	}
	for _, name := range []string{"download limit", "decompressed"} {
		if err := failures[name].Ingest(context.Background(), s); !errors.Is(err, ErrLimit) {
			t.Fatalf("%s: limit error not reported: %v", name, err)
		}
	}
	if err := (Client{MaxDecompressedBytes: -1}).Ingest(context.Background(), s); err == nil {
		t.Fatal("negative limit accepted")
	}
	if err := (Client{URL: serve(t, 200, bomb), MaxDownloadBytes: int64(len(bomb)), MaxDecompressedBytes: int64(big.Len())}).Ingest(context.Background(), s); err != nil {
		t.Fatalf("exact limits: %v", err)
	}
	if _, ok, _ := s.EPSS("CVE-2021-44228"); ok {
		t.Fatal("old score survived replacement")
	}
	if _, ok, _ := s.EPSS("CVE-2024-19999"); !ok {
		t.Fatal("new snapshot missing")
	}
}
