package reporter

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

func htmlFn(lang Lang) writeFn {
	return func(b *bytes.Buffer, s *orchestrator.Scan) error { return WriteHTML(b, s, lang) }
}

func TestHTMLGolden(t *testing.T) {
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
			name := c.name + "." + string(lang) + ".golden.html"
			t.Run(name, func(t *testing.T) {
				fn := htmlFn(lang)
				first := render(t, fn, c.scan(t, c.fs, c.gaps))
				again := render(t, fn, c.scan(t, c.fs, c.gaps))
				shuffled := render(t, fn, c.scan(t, reversed(c.fs), reversed(c.gaps)))
				if !bytes.Equal(first, again) || !bytes.Equal(first, shuffled) {
					t.Fatal("non-deterministic output")
				}
				if !bytes.HasPrefix(first, []byte("<!DOCTYPE html>\n")) || first[len(first)-1] != '\n' {
					t.Fatal("missing doctype or trailing newline")
				}
				checkGolden(t, name, first)
			})
		}
	}
}

func TestHTMLEmptyLanguageIsSpanish(t *testing.T) {
	scan := fullScan(t, fixtureFindings(), fixtureGaps())
	if !bytes.Equal(render(t, htmlFn(""), scan), render(t, htmlFn(ES), scan)) {
		t.Error("empty language is not Spanish")
	}
}

// allowedLink is the only kind of URL the report may contain: an informative
// <a href> to the ATT&CK site.
var allowedLink = regexp.MustCompile(`href="https://attack\.mitre\.org/(techniques|tactics)/[A-Z0-9/]+/"`)

func TestHTMLIsSelfContained(t *testing.T) {
	for _, lang := range []Lang{ES, EN} {
		for name, scan := range map[string]*orchestrator.Scan{
			"full":  fullScan(t, fixtureFindings(), fixtureGaps()),
			"empty": newScan(t, nil, nil),
		} {
			out := string(render(t, htmlFn(lang), scan))
			lower := strings.ToLower(out)
			for _, banned := range []string{"<script", "<link", "@import", "url(", "<img", "<iframe", "<object", "<embed"} {
				if strings.Contains(lower, banned) {
					t.Errorf("%s/%s: contains %q", lang, name, banned)
				}
			}
			links := allowedLink.FindAllString(out, -1)
			if name == "full" && len(links) == 0 {
				t.Errorf("%s/%s: expected ATT&CK links", lang, name)
			}
			rest := allowedLink.ReplaceAllString(out, "")
			for _, banned := range []string{"http://", "https://", "//"} {
				if i := strings.Index(rest, banned); i >= 0 {
					t.Errorf("%s/%s: external URL %q near %q", lang, name, banned, rest[max(0, i-40):min(len(rest), i+40)])
				}
			}
			if !strings.Contains(out, `<html lang="`+string(lang)+`">`) {
				t.Errorf("%s/%s: wrong lang attribute", lang, name)
			}
		}
	}
}

func TestHTMLEscapesExternalText(t *testing.T) {
	hostile := `<script>alert("x")</script> 'q' & <b>`
	f := fixtureFindings()[3]
	f.Summary = hostile
	f.Evidence = []findings.Evidence{{Kind: findings.Model, Source: hostile, Detail: hostile}}
	f.Techniques = []findings.Technique{{Framework: findings.ATTACK, ID: `T1"><script>`, Name: hostile}}
	f.Score.CVSSVector = hostile
	gap := findings.Gap{ComponentID: hostile, Agent: "osv", Reason: hostile}
	scan := newScan(t, []findings.Finding{f}, []findings.Gap{gap})
	scan.Target = hostile
	scan.Paths = []graph.AttackPath{{States: []string{hostile}, Steps: []graph.Edge{step(hostile, hostile, "javascript:alert(1)", hostile)}}}
	scan.Coverage = &orchestrator.Coverage{Tactics: []orchestrator.TacticCoverage{{ID: hostile, Name: hostile}}}
	out := string(render(t, htmlFn(EN), scan))

	for _, leaked := range []string{"<script", "<b>", `"x"`, "'q'"} {
		if strings.Contains(out, leaked) {
			t.Errorf("unescaped %q in output", leaked)
		}
	}
	want := "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &#39;q&#39; &amp; &lt;b&gt;"
	if !strings.Contains(out, "<dd>"+want+"</dd>") {
		t.Errorf("summary not escaped as %q", want)
	}
	// Only in-page anchors remain: hostile IDs never become links.
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(out, -1) {
		if !strings.HasPrefix(m[1], "#") {
			t.Errorf("hostile input produced link %q", m[1])
		}
	}
}

func TestHTMLContent(t *testing.T) {
	out := string(render(t, htmlFn(ES), fullScan(t, fixtureFindings(), fixtureGaps())))
	for _, want := range []string{
		"<title>Informe de vulnerabilidades — github.com/example/app</title>",
		`<dd class="mono">2026-11-30 14:15:00 UTC</dd>`,
		`<h1>Evaluación de dependencias: <span class="mono">github.com/<wbr>example/<wbr>app</span></h1>`,
		"<strong>potenciales</strong>",
		`<span class="sev sev-critical">Crítica</span>`,
		`<th scope="row"><span class="sev sev-unknown">Desconocida</span></th><td class="num">1</td>`,
		`<span class="tag kev">KEV: sí, explotada activamente</span>`,
		`<tr class="model-row"><td><span class="tag model">⚠ opinión del modelo</span> model</td>`,
		`<dd class="mono">CVE-2022-41723, GHSA-vvpx-j8f3-3w6h</dd>`,
		`<td class="mono pkg">golang.org/<wbr>x/<wbr>net<wbr>@v0.6.0</td><td class="mono nowrap">GO-2023-1571</td><td class="mono cve"><span class="nowrap">CVE-2022-41723</span></td>`,
		`<th scope="row"><span class="sev sev-high">Alta</span></th><td class="num">2</td><td class="num">1</td>`,
		"PiM registró <strong>5</strong> hallazgos potenciales (activos: 4; descartados por el verificador: 1)",
		"vulnerabilidades explotadas activamente: <strong>1</strong>.",
		"<dd>43.21 %</dd>",
		`<a href="https://attack.mitre.org/techniques/T1190/"`,
		`<a href="https://attack.mitre.org/tactics/TA0001/"`,
		"state:none → state:foothold → state:data",
		"golang.org/<wbr>x/<wbr>net<wbr>@v0.6.0 — GO-2023-1571",
		`<td class="mono">—</td><td class="mono">unknown-finding</td>`,
		`<td class="mono">pkg:<wbr>npm/<wbr>express</td><td>osv</td><td>unresolvable version range ^4</td>`,
	} {
		indexOrFail(t, out, want)
	}

	// Active findings by priority, then the remaining sections in report order.
	last := -1
	h3 := func(id string) string { return `— <span class="mono">` + id + "</span></h3>" }
	for _, id := range []string{h3("GO-2023-1571"), h3("GHSA-p6mc-m468-83gw"), h3("GHSA-hrpp-h998-j3pp"), h3("EXAMPLE-0001"),
		`id="paths"`, `id="coverage"`, `id="not-assessed"`, `id="discarded"`, h3("GHSA-xvch-5gv4-984h")} {
		i := indexOrFail(t, out, id)
		if i <= last {
			t.Fatalf("%q out of order", id)
		}
		last = i
	}

	if got := strings.Count(out, `<tr class="tactic`); got != 14 {
		t.Errorf("coverage grid has %d tactics, want 14", got)
	}
	if got := strings.Count(out, `<tr class="tactic reviewed">`); got != 5 {
		t.Errorf("coverage grid has %d reviewed tactics, want 5", got)
	}

	for _, lang := range []Lang{ES, EN} {
		empty := string(render(t, htmlFn(lang), newScan(t, nil, nil)))
		for _, k := range []string{kNoFindings, kNoPaths, kNoCoverage, kNoGaps, kNoDiscarded} {
			indexOrFail(t, empty, string(catalogHTML(catalogs[lang][k])))
		}
		indexOrFail(t, empty, `<strong class="sev sev-none">`+catalogs[lang][kSevNone]+`</strong>`)
	}
}

func TestHTMLCoverageFollowsScan(t *testing.T) {
	scan := newScan(t, nil, nil)
	scan.Coverage = &orchestrator.Coverage{Tactics: []orchestrator.TacticCoverage{
		{ID: "TA0001", Name: "Initial Access", Reviewed: true, Findings: 3},
		{ID: "TA0040", Name: "Impact"},
		{ID: "TA0099", Name: "Future Tactic"},
	}}
	out := string(render(t, htmlFn(EN), scan))
	if got := strings.Count(out, `<tr class="tactic`); got != 3 {
		t.Errorf("coverage grid has %d tactics, want 3", got)
	}
	indexOrFail(t, out, "Future Tactic")
}

func TestHTMLHeadingsInOrder(t *testing.T) {
	out := render(t, htmlFn(EN), fullScan(t, fixtureFindings(), fixtureGaps()))
	levels := regexp.MustCompile(`<h([1-6])[ >]`).FindAllSubmatch(out, -1)
	prev := 0
	for _, m := range levels {
		lvl := int(m[1][0] - '0')
		if lvl > prev+1 {
			t.Fatalf("heading level jumps from h%d to h%d", prev, lvl)
		}
		prev = lvl
	}
	if len(levels) == 0 || levels[0][1][0] != '1' || bytes.Count(out, []byte("<h1")) != 1 {
		t.Error("report must start with a single h1")
	}
}

func TestBreakable(t *testing.T) {
	cases := map[string]string{
		"jsonwebtoken@0.4.0":                         "jsonwebtoken<wbr>@0.4.0",
		"@fastify/busboy@2.1.1":                      "@fastify/<wbr>busboy<wbr>@2.1.1",
		"org.apache.logging.log4j:log4j-core@2.14.1": "org.apache.logging.log4j:<wbr>log4j-core<wbr>@2.14.1",
		"<b>&x": "&lt;b&gt;&amp;x",
		"":      "",
	}
	for in, want := range cases {
		if got := string(breakable(in)); got != want {
			t.Errorf("breakable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIDList(t *testing.T) {
	got := idList("CVE-2021-44228, CVE-2021-45046")
	if len(got) != 2 || got[0] != "CVE-2021-44228" || got[1] != "CVE-2021-45046" {
		t.Fatalf("idList = %q", got)
	}
	if got := idList("—"); len(got) != 1 || got[0] != "—" {
		t.Fatalf("idList(dash) = %q", got)
	}
}

func TestOverallRisk(t *testing.T) {
	texts := catalogs[EN]
	mk := func(sevs ...findings.Severity) []findings.Finding {
		var out []findings.Finding
		for _, s := range sevs {
			out = append(out, findings.Finding{Severity: s})
		}
		return out
	}
	cases := []struct {
		in   []findings.Finding
		want string
	}{
		{nil, "sev-none"},
		{mk(findings.Unknown), "sev-unknown"},
		{mk(findings.Unknown, findings.Low), "sev-low"},
		{mk(findings.Medium, findings.Critical, findings.High), "sev-critical"},
	}
	for _, c := range cases {
		if got := overallRisk(texts, c.in).Class; got != c.want {
			t.Errorf("overallRisk(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestCVEAliases(t *testing.T) {
	got := cveAliases([]string{"GHSA-vvpx-j8f3-3w6h", "CVE-2022-41723", "cve-2020-1", "CVE-2021-44228", "CVE-x"})
	if strings.Join(got, ",") != "CVE-2022-41723,CVE-2021-44228" {
		t.Errorf("cveAliases = %v", got)
	}
	if cveAliases(nil) != nil {
		t.Error("cveAliases(nil) is not nil")
	}
}

func TestCatalogHTML(t *testing.T) {
	cases := map[string]string{
		"# Title":                 "Title",
		"## A & B":                "A &amp; B",
		"> **Notice:** x **y** z": "<strong>Notice:</strong> x <strong>y</strong> z",
		"unbalanced **bold":       "unbalanced <strong>bold</strong>",
	}
	for in, want := range cases {
		if got := string(catalogHTML(in)); got != want {
			t.Errorf("catalogHTML(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestATTACKURLs(t *testing.T) {
	cases := map[string]string{
		"T1190":     "https://attack.mitre.org/techniques/T1190/",
		"T1059.001": "https://attack.mitre.org/techniques/T1059/001/",
		"T1":        "",
		"CWE-400":   "",
		"T1190/../": "",
	}
	for in, want := range cases {
		if got := techniqueURL(in); got != want {
			t.Errorf("techniqueURL(%q) = %q, want %q", in, got, want)
		}
	}
	if got := tacticURL("TA0001"); got != "https://attack.mitre.org/tactics/TA0001/" {
		t.Errorf("tacticURL(TA0001) = %q", got)
	}
	if got := tacticURL("TA1 x"); got != "" {
		t.Errorf("tacticURL accepted malformed ID: %q", got)
	}
}

func TestHTMLErrors(t *testing.T) {
	for _, lang := range []Lang{ES, EN} {
		var b bytes.Buffer
		if err := WriteHTML(&b, nil, lang); err == nil {
			t.Errorf("%s: accepted nil scan", lang)
		}
		if err := WriteHTML(&b, &orchestrator.Scan{ID: "x"}, lang); err == nil {
			t.Errorf("%s: accepted nil findings", lang)
		}
		if b.Len() != 0 {
			t.Errorf("%s: wrote output on error", lang)
		}
	}
	var b bytes.Buffer
	if err := WriteHTML(&b, newScan(t, nil, nil), "fr"); err == nil || b.Len() != 0 {
		t.Error("accepted unsupported language or wrote output")
	}
	scan := fullScan(t, fixtureFindings(), nil)
	for _, w := range []failWriter{{}, {short: true}} {
		if err := WriteHTML(w, scan, EN); err == nil {
			t.Errorf("WriteHTML ignored writer failure (short=%v)", w.short)
		}
	}
}

// A path such as /home/user/project has no place to wrap of its own, and in the
// title it made the page scroll sideways on a phone.
func TestHTMLTitleWrapsLongPaths(t *testing.T) {
	var b bytes.Buffer
	scan := &orchestrator.Scan{Target: "/home/runner/work/a-long-project", Findings: &findings.Set{}}
	if err := WriteHTML(&b, scan, ES); err != nil {
		t.Fatal(err)
	}
	if want := "/<wbr>home/<wbr>runner/<wbr>work/<wbr>a-long-project</span></h1>"; !strings.Contains(b.String(), want) {
		t.Errorf("the title does not have %q", want)
	}
}
