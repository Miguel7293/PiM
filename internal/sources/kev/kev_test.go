package kev

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/store"
)

const catalogJSON = `{
 "title": "CISA Catalog of Known Exploited Vulnerabilities",
 "catalogVersion": "2026.12.01",
 "count": 2,
 "vulnerabilities": [
  {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
   "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
   "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
   "knownRansomwareCampaignUse": "Known", "notes": "https://logging.apache.org", "cwes": ["CWE-917"]},
  {"cveID": "cve-2023-0001", "vendorProject": "Acme", "product": "Widget",
   "vulnerabilityName": "Widget bug", "dateAdded": "2023-01-02", "dueDate": "2023-01-23",
   "knownRansomwareCampaignUse": "Unknown", "notes": ""}
 ]
}`

func serve(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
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
	if err := (Client{URL: serve(t, 200, catalogJSON)}).Ingest(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.KEV("CVE-2021-44228")
	if err != nil || !ok || got.Vendor != "Apache" || got.Product != "Log4j2" || !got.KnownRansomware || got.DueDate != "2021-12-24" {
		t.Fatalf("present: %+v %v %v", got, ok, err)
	}
	got, ok, err = s.KEV("CVE-2023-0001")
	if err != nil || !ok || got.KnownRansomware || got.CVEID != "CVE-2023-0001" {
		t.Fatalf("normalized: %+v %v %v", got, ok, err)
	}
	if _, ok, err = s.KEV("CVE-2020-0001"); ok || err != nil {
		t.Fatalf("absent: %v %v", ok, err)
	}

	failures := map[string]Client{
		"http status":    {URL: serve(t, 500, catalogJSON)},
		"corrupt json":   {URL: serve(t, 200, catalogJSON[:100])},
		"trailing data":  {URL: serve(t, 200, catalogJSON+"{}")},
		"no vulns":       {URL: serve(t, 200, `{"title":"x"}`)},
		"missing cveID":  {URL: serve(t, 200, `{"vulnerabilities":[{"vendorProject":"x"}]}`)},
		"bad cveID":      {URL: serve(t, 200, `{"vulnerabilities":[{"cveID":"CVE-1"}]}`)},
		"count mismatch": {URL: serve(t, 200, strings.Replace(catalogJSON, `"count": 2`, `"count": 3`, 1))},
		"size limit":     {URL: serve(t, 200, catalogJSON), MaxDownloadBytes: 64},
	}
	for name, c := range failures {
		if err := c.Ingest(context.Background(), s); err == nil {
			t.Errorf("%s: expected error", name)
		}
		if _, ok, _ := s.KEV("CVE-2021-44228"); !ok {
			t.Fatalf("%s: previous snapshot lost", name)
		}
	}
	if err := (Client{MaxDownloadBytes: -1}).Ingest(context.Background(), s); err == nil {
		t.Fatal("negative limit accepted")
	}
}
