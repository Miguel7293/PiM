package reporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM-/internal/findings"
	"github.com/Miguel7293/PiM-/internal/orchestrator"
)

var update = flag.Bool("update", false, "regenerate reporter golden files")

func fixtureFindings() []findings.Finding {
	return []findings.Finding{
		{
			ComponentID: "pkg:npm/lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.15",
			VulnID: "GHSA-p6mc-m468-83gw", Aliases: []string{"CVE-2020-8203"},
			Summary: "Prototype pollution in lodash", Severity: findings.High, Score: findings.Score{CVSS: 7.4},
			Evidence: []findings.Evidence{
				{Kind: findings.Manifest, Source: "package-lock.json", Detail: "lodash 4.17.15", Location: "package-lock.json:42"},
				{Kind: findings.Advisory, Source: "osv", Detail: "affected < 4.17.19"},
			},
			Status: findings.Supported, Agent: "osv",
		},
		{
			ComponentID: "pkg:golang/golang.org/x/net", Ecosystem: "Go", Package: "golang.org/x/net", Version: "v0.6.0",
			VulnID: "GO-2023-1571", Aliases: []string{"CVE-2022-41723", "GHSA-vvpx-j8f3-3w6h"},
			Summary: "Denial of service via crafted HTTP/2 stream", Severity: findings.Critical,
			Evidence: []findings.Evidence{
				{Kind: findings.VersionRange, Source: "osv", Detail: "introduced 0, fixed v0.7.0"},
				{Kind: findings.Model, Source: "triage-model", Detail: "the vulnerable handler appears reachable"},
			},
			Status: findings.Candidate, Agent: "osv",
		},
		{
			ComponentID: "pkg:npm/minimist", Ecosystem: "npm", Package: "minimist", Version: "1.2.5",
			VulnID: "GHSA-xvch-5gv4-984h", Severity: findings.Medium,
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: "affected < 1.2.6"}},
			Status:   findings.Unsupported, Agent: "osv",
		},
		{
			ComponentID: "pkg:npm/left-pad", Ecosystem: "npm", Package: "left-pad", Version: "1.0.0",
			VulnID: "EXAMPLE-0001", Severity: findings.Unknown,
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: "no CVSS score"}},
			Status:   findings.Candidate, Agent: "osv",
		},
	}
}

func fixtureGaps() []findings.Gap {
	return []findings.Gap{
		{ComponentID: "pkg:pypi/requests", Agent: "osv", Reason: "ecosystem not mirrored"},
		{ComponentID: "pkg:npm/express", Agent: "osv", Reason: "unresolvable version range ^4"},
	}
}

func newScan(t *testing.T, fs []findings.Finding, gaps []findings.Gap) *orchestrator.Scan {
	t.Helper()
	set := &findings.Set{}
	for _, f := range fs {
		if err := set.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range gaps {
		if err := set.AddGap(g); err != nil {
			t.Fatal(err)
		}
	}
	return &orchestrator.Scan{
		ID:     "scan-1",
		Target: "github.com/example/app",
		Scope:  "repositorio github.com/example/app (solo análisis estático)",
		// A non-UTC zone checks that the report converts to UTC.
		StartedAt: time.Date(2026, 11, 30, 9, 15, 0, 0, time.FixedZone("UTC-5", -5*3600)),
		Findings:  set,
	}
}

func reversed[T any](in []T) []T {
	out := make([]T, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

func render(t *testing.T, fn func(*bytes.Buffer, *orchestrator.Scan) error, scan *orchestrator.Scan) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := fn(&b, scan); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func jsonFn(b *bytes.Buffer, s *orchestrator.Scan) error     { return WriteJSON(b, s) }
func markdownFn(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteMarkdown(b, s) }

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch for %s; regenerate with go test ./internal/agents/reporter -update\ngot:\n%s", name, got)
	}
}

func TestGolden(t *testing.T) {
	cases := []struct {
		name     string
		findings []findings.Finding
		gaps     []findings.Gap
	}{
		{"full", fixtureFindings(), fixtureGaps()},
		{"empty", nil, nil},
	}
	formats := []struct {
		ext string
		fn  func(*bytes.Buffer, *orchestrator.Scan) error
	}{
		{"json", jsonFn},
		{"md", markdownFn},
	}
	for _, c := range cases {
		for _, f := range formats {
			t.Run(c.name+"."+f.ext, func(t *testing.T) {
				first := render(t, f.fn, newScan(t, c.findings, c.gaps))
				again := render(t, f.fn, newScan(t, c.findings, c.gaps))
				shuffled := render(t, f.fn, newScan(t, reversed(c.findings), reversed(c.gaps)))
				if !bytes.Equal(first, again) || !bytes.Equal(first, shuffled) {
					t.Fatal("non-deterministic output")
				}
				if f.ext == "json" && (!json.Valid(first) || first[len(first)-1] != '\n') {
					t.Fatal("invalid JSON or missing trailing newline")
				}
				checkGolden(t, c.name+".golden."+f.ext, first)
			})
		}
	}
}

func TestMarkdownContent(t *testing.T) {
	md := string(render(t, markdownFn, newScan(t, fixtureFindings(), fixtureGaps())))
	for _, want := range []string{
		"2026-11-30 14:15:00 UTC",
		"**potenciales**",
		"**[" + textModelOpinion + "]** model",
		"CVE-2022-41723, GHSA-vvpx-j8f3-3w6h",
		"| pkg:npm/express | osv | unresolvable version range ^4 |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	order := []string{"GO-2023-1571", "GHSA-p6mc-m468-83gw", "GHSA-xvch-5gv4-984h", "EXAMPLE-0001"}
	last := -1
	for _, id := range order {
		i := strings.Index(md, "— "+id)
		if i <= last {
			t.Fatalf("finding %s out of severity order", id)
		}
		last = i
	}

	empty := string(render(t, markdownFn, newScan(t, nil, nil)))
	for _, want := range []string{textNoFindings, textNoGaps} {
		if !strings.Contains(empty, want) {
			t.Errorf("empty markdown missing %q", want)
		}
	}
}

// unescapedPipes counts table cell separators, ignoring escaped "\|".
func unescapedPipes(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '|':
			n++
		}
	}
	return n
}

func TestMarkdownEscapesExternalText(t *testing.T) {
	hostile := "a | b\nc\r\nd `code` e\\"
	f := fixtureFindings()[2]
	f.Summary = hostile
	f.Evidence = []findings.Evidence{{Kind: findings.Advisory, Source: "osv|x", Detail: hostile}}
	gap := findings.Gap{ComponentID: "pkg:npm/x|y", Agent: "osv", Reason: hostile}
	md := string(render(t, markdownFn, newScan(t, []findings.Finding{f}, []findings.Gap{gap})))

	wantSummary := "- **" + textFindingSummary + ":** a \\| b c d \\`code\\` e\\\\"
	if !strings.Contains(md, wantSummary+"\n") {
		t.Fatalf("summary not escaped on one line, want %q in:\n%s", wantSummary, md)
	}
	if strings.Contains(md, "`code`") || strings.Contains(md, "\r") {
		t.Fatal("raw backticks or carriage return leaked into markdown")
	}
	var gapRow string
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "| pkg:npm/x") {
			gapRow = l
		}
	}
	if gapRow == "" {
		t.Fatalf("gap row missing or split across lines:\n%s", md)
	}
	if got := unescapedPipes(gapRow); got != 4 {
		t.Fatalf("gap row has %d cell separators, want 4: %q", got, gapRow)
	}
}

func TestEscape(t *testing.T) {
	cases := map[string]string{
		"plain":     "plain",
		"a|b":       `a\|b`,
		"x`y":       "x\\`y",
		"l1\nl2":    "l1 l2",
		"l1\r\nl2":  "l1 l2",
		`back\`:     `back\\`,
		`already\|`: `already\\\|`,
	}
	for in, want := range cases {
		if got := escape(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
}

type failWriter struct{ short bool }

func (w failWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 1, nil
	}
	return 0, errors.New("boom")
}

func TestErrors(t *testing.T) {
	writers := map[string]func(*bytes.Buffer, *orchestrator.Scan) error{"json": jsonFn, "md": markdownFn}
	for name, fn := range writers {
		var b bytes.Buffer
		if err := fn(&b, nil); err == nil {
			t.Errorf("%s: accepted nil scan", name)
		}
		if err := fn(&b, &orchestrator.Scan{ID: "x"}); err == nil {
			t.Errorf("%s: accepted nil findings", name)
		}
		if b.Len() != 0 {
			t.Errorf("%s: wrote output on error", name)
		}
	}
	scan := newScan(t, fixtureFindings(), nil)
	for _, w := range []failWriter{{}, {short: true}} {
		if err := WriteJSON(w, scan); err == nil {
			t.Errorf("WriteJSON ignored writer failure (short=%v)", w.short)
		}
		if err := WriteMarkdown(w, scan); err == nil {
			t.Errorf("WriteMarkdown ignored writer failure (short=%v)", w.short)
		}
	}
}
