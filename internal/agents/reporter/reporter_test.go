package reporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

var update = flag.Bool("update", false, "regenerate reporter golden files")

func fixtureFindings() []findings.Finding {
	return []findings.Finding{
		{
			ComponentID: "pkg:npm/lodash", Ecosystem: "npm", Package: "lodash", Version: "4.17.15",
			VulnID: "GHSA-p6mc-m468-83gw", Aliases: []string{"CVE-2020-8203"},
			Summary: "Prototype pollution in lodash", Severity: findings.High,
			Score: findings.Score{CVSS: 7.4, CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", EPSS: 0.0123, Priority: 44.9},
			Techniques: []findings.Technique{
				{Framework: findings.CWE, ID: "CWE-1321", Name: "Prototype Pollution"},
				{Framework: findings.CAPEC, ID: "CAPEC-1", Name: "Accessing Functionality Not Properly Constrained by ACLs"},
				{Framework: findings.OWASP, ID: "A03:2021", Name: "Injection"},
			},
			Evidence: []findings.Evidence{
				{Kind: findings.Manifest, Source: "package-lock.json", Detail: "lodash 4.17.15", Location: "package-lock.json:42"},
				{Kind: findings.Advisory, Source: "osv", Detail: "affected < 4.17.19"},
				{Kind: findings.Reachability, Source: "verifier", Detail: "produccion: app -> lodash"},
			},
			Status: findings.Supported, Agent: "osv",
			Usage: &findings.Usage{State: findings.FunctionUsed, Function: "zipObjectDeep", LocationsTotal: 5,
				Locations: []findings.UsageLocation{{File: "src/lib/merge.js", Line: 12}, {File: "src/routes/user.ts", Line: 3}}},
		},
		{
			ComponentID: "pkg:golang/golang.org/x/net", Ecosystem: "Go", Package: "golang.org/x/net", Version: "v0.6.0",
			VulnID: "GO-2023-1571", Aliases: []string{"CVE-2022-41723", "GHSA-vvpx-j8f3-3w6h"},
			Summary: "Denial of service via crafted HTTP/2 stream", Severity: findings.High,
			Score: findings.Score{CVSS: 7.5, EPSS: 0.4321, KEV: true, Priority: 95},
			Techniques: []findings.Technique{
				{Framework: findings.CWE, ID: "CWE-400", Name: "Uncontrolled Resource Consumption"},
				{Framework: findings.ATTACK, ID: "T1499", Name: "Endpoint Denial of Service"},
				{Framework: findings.ATTACK, ID: "T1190", Name: "Exploit Public-Facing Application"},
			},
			Evidence: []findings.Evidence{
				{Kind: findings.VersionRange, Source: "osv", Detail: "introduced 0, fixed v0.7.0"},
				{Kind: findings.Model, Source: "triage-model", Detail: "the vulnerable handler appears reachable"},
			},
			Status: findings.Candidate, Agent: "osv",
		},
		{
			ComponentID: "pkg:npm/minimist", Ecosystem: "npm", Package: "minimist", Version: "1.2.5",
			VulnID: "GHSA-xvch-5gv4-984h", Severity: findings.Critical,
			Score:    findings.Score{CVSS: 9.8, Priority: 60.2},
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: "affected < 1.2.6"}},
			Status:   findings.Unsupported, Agent: "osv",
			Usage: &findings.Usage{State: findings.UsageUnknown, Reason: "dynamic_loading"},
		},
		{
			ComponentID: "pkg:npm/left-pad", Ecosystem: "npm", Package: "left-pad", Version: "1.0.0",
			VulnID: "EXAMPLE-0001", Severity: findings.Unknown,
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: "no CVSS score"}},
			Status:   findings.Candidate, Agent: "osv",
			Usage: &findings.Usage{State: findings.NotFound, Reason: "tests_only"},
		},
		{
			ComponentID: "pkg:npm/qs", Ecosystem: "npm", Package: "qs", Version: "6.5.2",
			VulnID: "GHSA-hrpp-h998-j3pp", Severity: findings.Critical,
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: "affected < 6.5.3"}},
			Status:   findings.Candidate, Agent: "osv",
			Usage: &findings.Usage{State: findings.ViaDependency, Via: "express", Locations: []findings.UsageLocation{{File: "app.js", Line: 1}}},
		},
	}
}

func fixtureGaps() []findings.Gap {
	return []findings.Gap{
		{ComponentID: "pkg:pypi/requests", Agent: "osv", Reason: "ecosystem not mirrored"},
		{ComponentID: "pkg:npm/express", Agent: "osv", Reason: "unresolvable version range ^4"},
	}
}

func step(from, to, technique, findingID string) graph.Edge {
	return graph.Edge{From: from, To: to, Kind: graph.AttackStep, Attrs: map[string]string{
		"technique": technique, "tactic": "TA0001", "finding": findingID,
	}}
}

func fixturePaths() []graph.AttackPath {
	xnet := findings.NewID("pkg:golang/golang.org/x/net", "GO-2023-1571")
	lodash := findings.NewID("pkg:npm/lodash", "GHSA-p6mc-m468-83gw")
	return []graph.AttackPath{
		{
			States:   []string{"state:none", "state:impact"},
			Steps:    []graph.Edge{step("state:none", "state:impact", "T1499", xnet)},
			Priority: 95,
		},
		{
			States: []string{"state:none", "state:foothold", "state:data"},
			Steps: []graph.Edge{
				step("state:none", "state:foothold", "T1190", lodash),
				step("state:foothold", "state:data", "", "unknown-finding"),
			},
			Priority: 44.9,
		},
	}
}

func fixtureCoverage() *orchestrator.Coverage {
	tactics := []struct{ id, name string }{
		{"TA0043", "Reconnaissance"}, {"TA0042", "Resource Development"},
		{"TA0001", "Initial Access"}, {"TA0002", "Execution"}, {"TA0003", "Persistence"},
		{"TA0004", "Privilege Escalation"}, {"TA0005", "Defense Evasion"},
		{"TA0006", "Credential Access"}, {"TA0007", "Discovery"}, {"TA0008", "Lateral Movement"},
		{"TA0009", "Collection"}, {"TA0011", "Command and Control"},
		{"TA0010", "Exfiltration"}, {"TA0040", "Impact"},
	}
	counts := map[string]int{"TA0001": 2, "TA0040": 1}
	reviewed := map[string]bool{"TA0001": true, "TA0002": true, "TA0004": true, "TA0006": true, "TA0040": true}
	c := &orchestrator.Coverage{}
	for _, t := range tactics {
		c.Tactics = append(c.Tactics, orchestrator.TacticCoverage{
			ID: t.id, Name: t.name, Reviewed: reviewed[t.id], Findings: counts[t.id],
		})
	}
	return c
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

func fullScan(t *testing.T, fs []findings.Finding, gaps []findings.Gap) *orchestrator.Scan {
	t.Helper()
	s := newScan(t, fs, gaps)
	s.Paths = fixturePaths()
	s.Coverage = fixtureCoverage()
	return s
}

func reversed[T any](in []T) []T {
	out := make([]T, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

type writeFn func(*bytes.Buffer, *orchestrator.Scan) error

func render(t *testing.T, fn writeFn, scan *orchestrator.Scan) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := fn(&b, scan); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func jsonFn(lang Lang) writeFn {
	return func(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteJSONLang(b, s, lang) }
}

func markdownFn(lang Lang) writeFn {
	return func(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteMarkdownLang(b, s, lang) }
}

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
		name string
		scan func(*testing.T, []findings.Finding, []findings.Gap) *orchestrator.Scan
		fs   []findings.Finding
		gaps []findings.Gap
	}{
		{"full", fullScan, fixtureFindings(), fixtureGaps()},
		{"empty", newScan, nil, nil},
	}
	for _, c := range cases {
		for _, lang := range []Lang{ES, EN} {
			for ext, fn := range map[string]writeFn{"json": jsonFn(lang), "md": markdownFn(lang)} {
				name := c.name + "." + string(lang) + ".golden." + ext
				t.Run(name, func(t *testing.T) {
					first := render(t, fn, c.scan(t, c.fs, c.gaps))
					again := render(t, fn, c.scan(t, c.fs, c.gaps))
					shuffled := render(t, fn, c.scan(t, reversed(c.fs), reversed(c.gaps)))
					if !bytes.Equal(first, again) || !bytes.Equal(first, shuffled) {
						t.Fatal("non-deterministic output")
					}
					if ext == "json" && (!json.Valid(first) || first[len(first)-1] != '\n') {
						t.Fatal("invalid JSON or missing trailing newline")
					}
					checkGolden(t, name, first)
				})
			}
		}
	}
}

func TestLegacyFunctionsAreSpanish(t *testing.T) {
	scan := fullScan(t, fixtureFindings(), fixtureGaps())
	legacyMD := render(t, func(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteMarkdown(b, s) }, scan)
	legacyJSON := render(t, func(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteJSON(b, s) }, scan)
	if !bytes.Equal(legacyMD, render(t, markdownFn(ES), scan)) {
		t.Error("WriteMarkdown differs from WriteMarkdownLang(ES)")
	}
	if !bytes.Equal(legacyJSON, render(t, jsonFn(ES), scan)) {
		t.Error("WriteJSON differs from WriteJSONLang(ES)")
	}
	if !bytes.Equal(render(t, markdownFn(""), scan), legacyMD) {
		t.Error("empty language is not Spanish")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestCatalogParity(t *testing.T) {
	es, en := catalogs[ES], catalogs[EN]
	for _, k := range keys(es) {
		if _, ok := en[k]; !ok {
			t.Errorf("key %q in es but not in en", k)
		}
	}
	for _, k := range keys(en) {
		if _, ok := es[k]; !ok {
			t.Errorf("key %q in en but not in es", k)
		}
	}
	for lang, c := range catalogs {
		for k, v := range c {
			if v == "" {
				t.Errorf("%s: empty text for key %q", lang, k)
			}
		}
		for _, k := range severityKeys {
			if c[k] == "" {
				t.Errorf("%s: missing severity key %q", lang, k)
			}
		}
		for _, k := range statusKeys {
			if c[k] == "" {
				t.Errorf("%s: missing status key %q", lang, k)
			}
		}
	}
}

func TestUnsupportedLanguage(t *testing.T) {
	var b bytes.Buffer
	scan := newScan(t, nil, nil)
	if err := WriteMarkdownLang(&b, scan, "fr"); err == nil {
		t.Error("markdown accepted unsupported language")
	}
	if err := WriteJSONLang(&b, scan, "fr"); err == nil {
		t.Error("json accepted unsupported language")
	}
	if b.Len() != 0 {
		t.Error("wrote output on error")
	}
}

func indexOrFail(t *testing.T, s, sub string) int {
	t.Helper()
	i := strings.Index(s, sub)
	if i < 0 {
		t.Fatalf("missing %q in:\n%s", sub, s)
	}
	return i
}

func TestMarkdownContent(t *testing.T) {
	md := string(render(t, markdownFn(ES), fullScan(t, fixtureFindings(), fixtureGaps())))
	for _, want := range []string{
		"2026-11-30 14:15:00 UTC",
		"**potenciales**",
		"- **Explotados activamente (KEV):** 1\n",
		"- **Respaldados:** 1\n- **Candidatos:** 3\n- **No respaldados:** 1\n",
		"**[" + catalogs[ES][kModelOpinion] + "]** model",
		"CVE-2022-41723, GHSA-vvpx-j8f3-3w6h",
		"- **CVSS:** 7.4 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H)\n",
		"- **EPSS:** 43.21 %\n",
		"  - ATT&CK: T1190 (Exploit Public-Facing Application), T1499 (Endpoint Denial of Service)\n",
		"- **Estados:** state:none → state:foothold → state:data\n",
		"técnica: T1499 — hallazgo: golang.org/x/net@v0.6.0 — GO-2023-1571",
		"técnica: — — hallazgo: unknown-finding",
		"| TA0001 | Initial Access | sí | 2 |",
		"| TA0005 | Defense Evasion | no | 0 |",
		"| pkg:npm/express | osv | unresolvable version range ^4 |",
	} {
		indexOrFail(t, md, want)
	}

	// Priority first (unprioritized last), then severity; unsupported in its own final section.
	last := -1
	for _, id := range []string{"— GO-2023-1571", "— GHSA-p6mc-m468-83gw", "— GHSA-hrpp-h998-j3pp", "— EXAMPLE-0001",
		catalogs[ES][kPaths], catalogs[ES][kCoverage], catalogs[ES][kNotAssessed], catalogs[ES][kDiscarded], "— GHSA-xvch-5gv4-984h"} {
		i := indexOrFail(t, md, id)
		if i <= last {
			t.Fatalf("%q out of order", id)
		}
		last = i
	}

	for _, lang := range []Lang{ES, EN} {
		empty := string(render(t, markdownFn(lang), newScan(t, nil, nil)))
		for _, k := range []string{kNoFindings, kNoPaths, kNoCoverage, kNoGaps, kNoDiscarded} {
			indexOrFail(t, empty, catalogs[lang][k])
		}
	}
}

func TestJSONContent(t *testing.T) {
	scan := fullScan(t, fixtureFindings(), fixtureGaps())
	for _, lang := range []Lang{ES, EN} {
		var got struct {
			Language   string             `json:"language"`
			Disclaimer string             `json:"disclaimer"`
			Summary    summary            `json:"summary"`
			Findings   []findings.Finding `json:"findings"`
			Paths      []graph.AttackPath `json:"paths"`
			Coverage   *orchestrator.Coverage
		}
		if err := json.Unmarshal(render(t, jsonFn(lang), scan), &got); err != nil {
			t.Fatal(err)
		}
		if got.Language != string(lang) || got.Disclaimer == "" || strings.HasPrefix(got.Disclaimer, ">") {
			t.Errorf("%s: language %q, disclaimer %q", lang, got.Language, got.Disclaimer)
		}
		if got.Summary.KEV != 1 || len(got.Paths) != 2 || got.Coverage == nil || len(got.Coverage.Tactics) != 14 {
			t.Errorf("%s: summary/paths/coverage not carried: %+v", lang, got.Summary)
		}
		if n := len(got.Findings); n != 5 || got.Findings[0].VulnID != "GO-2023-1571" || got.Findings[n-1].Status != findings.Unsupported {
			t.Errorf("%s: findings not in report order", lang)
		}
	}
	var empty struct {
		Paths    json.RawMessage `json:"paths"`
		Coverage json.RawMessage `json:"coverage"`
	}
	if err := json.Unmarshal(render(t, jsonFn(EN), newScan(t, nil, nil)), &empty); err != nil {
		t.Fatal(err)
	}
	if string(empty.Paths) != "[]" || string(empty.Coverage) != "null" {
		t.Errorf("empty scan: paths %s, coverage %s", empty.Paths, empty.Coverage)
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
	f := fixtureFindings()[3]
	f.Summary = hostile
	f.Evidence = []findings.Evidence{{Kind: findings.Advisory, Source: "osv|x", Detail: hostile}}
	f.Techniques = []findings.Technique{{Framework: findings.CWE, ID: "CWE-1", Name: hostile}}
	f.Score.CVSSVector = hostile
	gap := findings.Gap{ComponentID: "pkg:npm/x|y", Agent: "osv", Reason: hostile}
	scan := newScan(t, []findings.Finding{f}, []findings.Gap{gap})
	scan.Paths = []graph.AttackPath{{States: []string{"a|b", "c\nd"}, Steps: []graph.Edge{step("a|b", "c\nd", hostile, hostile)}}}
	scan.Coverage = &orchestrator.Coverage{Tactics: []orchestrator.TacticCoverage{{ID: "TA|1", Name: hostile}}}
	md := string(render(t, markdownFn(ES), scan))

	wantSummary := "- **" + catalogs[ES][kFindingSummary] + ":** a \\| b c d \\`code\\` e\\\\"
	if !strings.Contains(md, wantSummary+"\n") {
		t.Fatalf("summary not escaped on one line, want %q in:\n%s", wantSummary, md)
	}
	if strings.Contains(md, "`code`") || strings.Contains(md, "\r") {
		t.Fatal("raw backticks or carriage return leaked into markdown")
	}
	rows := map[string]int{"| pkg:npm/x": 4, "| TA": 5}
	for prefix, want := range rows {
		var row string
		for _, l := range strings.Split(md, "\n") {
			if strings.HasPrefix(l, prefix) {
				row = l
			}
		}
		if row == "" {
			t.Fatalf("row %q missing or split across lines:\n%s", prefix, md)
		}
		if got := unescapedPipes(row); got != want {
			t.Fatalf("row has %d cell separators, want %d: %q", got, want, row)
		}
	}
}

func TestMarkdownNeutralizesLinksAndHTML(t *testing.T) {
	hostile := "<img src=x> [a](http://x) ![i](http://x) https://x"
	f := fixtureFindings()[3]
	f.Version = hostile
	f.Summary = hostile
	f.Evidence = []findings.Evidence{{Kind: findings.Model, Source: hostile, Detail: hostile}}
	f.Techniques = []findings.Technique{{Framework: findings.ATTACK, ID: "T1", Name: hostile}}
	gap := findings.Gap{ComponentID: hostile, Agent: "osv", Reason: hostile}
	scan := newScan(t, []findings.Finding{f}, []findings.Gap{gap})
	scan.Target = hostile
	scan.Scope = hostile
	for _, lang := range []Lang{ES, EN} {
		md := string(render(t, markdownFn(lang), scan))
		for _, leaked := range []string{"<img", "](", "http://", "https://"} {
			if strings.Contains(md, leaked) {
				t.Errorf("%s: %q leaked into markdown:\n%s", lang, leaked, md)
			}
		}
		if !strings.Contains(md, `&lt;img src=x&gt; \[a\]\(hxxp://x\) \!\[i\]\(hxxp://x\) hxxps://x`) {
			t.Errorf("%s: hostile text not rendered literally:\n%s", lang, md)
		}
	}
}

// gfmAutolink approximates the GFM extended autolink rules (www., http(s)://,
// ftp://, mailto:/xmpp: and bare e-mail addresses ending in a letter), plus
// javascript:, on markdown whose backslash escapes have been resolved.
var gfmAutolink = regexp.MustCompile(`(?i)www\.[a-z0-9_-]|\b(?:https?|ftp|file)://|(?:mailto|xmpp|javascript):|[a-z0-9.+_-]@(?:[a-z0-9_-]+\.)+[a-z0-9_-]*[a-z]`)

var mdBackslashEscape = regexp.MustCompile("\\\\([!-/:-@\\[-`{-~])")

func TestMarkdownNeutralizesAutolinks(t *testing.T) {
	hostiles := []string{"www.evil.example", "a@evil.example", "mailto:a@evil.example", "xmpp:a@evil.example", "ftp://evil.example", "file:///etc/passwd", "javascript:alert(1)"}
	hostile := strings.Join(hostiles, " ")
	f := fixtureFindings()[3]
	f.Summary = hostile
	f.Evidence = []findings.Evidence{{Kind: findings.Advisory, Source: "osv", Detail: hostile}}
	gap := findings.Gap{ComponentID: "pkg:npm/@scope/pkg@1.2.3", Agent: "osv", Reason: hostile}
	scan := newScan(t, []findings.Finding{f}, []findings.Gap{gap})
	for _, lang := range []Lang{ES, EN} {
		md := string(render(t, markdownFn(lang), scan))
		rendered := mdBackslashEscape.ReplaceAllString(md, "$1")
		if m := gfmAutolink.FindAllString(rendered, -1); len(m) > 0 {
			t.Errorf("%s: autolinks survived: %q\n%s", lang, m, md)
		}
		for _, h := range hostiles {
			if strings.Contains(md, h) {
				t.Errorf("%s: %q left verbatim", lang, h)
			}
		}
		for _, keep := range []string{"pkg:npm/@scope/pkg@1.2.3", "left-pad@1.0.0"} {
			if !strings.Contains(md, keep) {
				t.Errorf("%s: %q was altered:\n%s", lang, keep, md)
			}
		}
	}
}

func TestEscape(t *testing.T) {
	cases := map[string]string{
		"plain":                   "plain",
		"a|b":                     `a\|b`,
		"x`y":                     "x\\`y",
		"l1\nl2":                  "l1 l2",
		"l1\r\nl2":                "l1 l2",
		`back\`:                   `back\\`,
		`already\|`:               `already\\\|`,
		"<img>":                   "&lt;img&gt;",
		"[a](b)":                  `\[a\]\(b\)`,
		"![i](b)":                 `\!\[i\]\(b\)`,
		"*a* _b_":                 `\*a\* \_b\_`,
		"# h":                     `\# h`,
		"http://x":                "hxxp://x",
		"HTTPS://x":               "HxxPS://x",
		"httpx":                   "httpx",
		"www.evil.example":        `www\[.\]evil.example`,
		"WWW.evil.example":        `WWW\[.\]evil.example`,
		"a@evil.example":          `a\[@\]evil.example`,
		"a_b@evil.example":        `a\_b\[@\]evil.example`,
		"mailto:a@evil.example":   `mailto\[:\]a\[@\]evil.example`,
		"xmpp:a@evil.example":     `xmpp\[:\]a\[@\]evil.example`,
		"ftp://evil.example":      `ftp\[:\]//evil.example`,
		"file:///etc/passwd":      `file\[:\]///etc/passwd`,
		"javascript:alert(1)":     `javascript\[:\]alert\(1\)`,
		"_mailto:x":               `\_mailto\[:\]x`,
		"profile: x":              "profile: x",
		"@scope/pkg":              "@scope/pkg",
		"~~x~~":                   `\~\~x\~\~`,
		"a&#124;b":                `a&amp;\#124;b`,
		"1.2.3":                   "1.2.3",
		"pkg@1.2.3":               "pkg@1.2.3",
		"@scope/pkg@1.2.3":        "@scope/pkg@1.2.3",
		"golang.org/x/net@v0.6.0": "golang.org/x/net@v0.6.0",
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
	for _, lang := range []Lang{ES, EN} {
		writers := map[string]writeFn{"json": jsonFn(lang), "md": markdownFn(lang)}
		for name, fn := range writers {
			var b bytes.Buffer
			if err := fn(&b, nil); err == nil {
				t.Errorf("%s/%s: accepted nil scan", lang, name)
			}
			if err := fn(&b, &orchestrator.Scan{ID: "x"}); err == nil {
				t.Errorf("%s/%s: accepted nil findings", lang, name)
			}
			if b.Len() != 0 {
				t.Errorf("%s/%s: wrote output on error", lang, name)
			}
		}
	}
	scan := fullScan(t, fixtureFindings(), nil)
	for _, w := range []failWriter{{}, {short: true}} {
		if err := WriteJSONLang(w, scan, EN); err == nil {
			t.Errorf("WriteJSONLang ignored writer failure (short=%v)", w.short)
		}
		if err := WriteMarkdownLang(w, scan, EN); err == nil {
			t.Errorf("WriteMarkdownLang ignored writer failure (short=%v)", w.short)
		}
	}
}
