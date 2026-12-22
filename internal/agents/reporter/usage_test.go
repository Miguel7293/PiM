package reporter

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/verifier"
	"github.com/Miguel7293/PiM/internal/findings"
)

// reachReasons reads the reason codes from the source of the reach agent, so a
// new one cannot be forgotten here.
func reachReasons(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "reach", "reasons.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			for _, v := range spec.(*ast.ValueSpec).Values {
				lit, ok := v.(*ast.BasicLit)
				if !ok {
					t.Fatalf("reasons.go: constant is not a literal: %T", v)
				}
				code, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, code)
			}
		}
	}
	if len(out) < 20 {
		t.Fatalf("found only %d reasons in reasons.go: %q", len(out), out)
	}
	return out
}

func TestUsageTextsAreComplete(t *testing.T) {
	reasons := reachReasons(t)
	for lang, texts := range catalogs {
		for _, reason := range reasons {
			if texts[usageReasonPrefix+reason] == "" {
				t.Errorf("%s: reason %q has no text", lang, reason)
			}
		}
		for _, s := range usageOrder {
			if texts[usageStatePrefix+string(s)] == "" || texts[usageHelpPrefix+string(s)] == "" {
				t.Errorf("%s: state %q has no text", lang, s)
			}
		}
	}
	if es := catalogs[ES][usageStatePrefix+"not_found"]; es != "No se vio uso (no significa que sea seguro)" {
		t.Errorf("not_found = %q", es)
	}
	if got := usageNote(catalogs[EN], findings.Usage{State: findings.UsageUnknown, Reason: "brand_new"}); got != "Reason: brand new." {
		t.Errorf("untranslated reason = %q", got)
	}
}

func TestUsageInReports(t *testing.T) {
	scan := fullScan(t, fixtureFindings(), fixtureGaps())
	md := string(render(t, markdownFn(ES), scan))
	for _, want := range []string{
		"### Uso en el código del proyecto\n\n| Uso en el código | Hallazgos |\n| --- | ---: |\n" +
			"| Usa la función vulnerable | 1 |\n| Usa el paquete | 0 |\n| Llega por otra dependencia | 1 |\n| No se pudo saber | 1 |\n" +
			"| No se vio uso (no significa que sea seguro) | 1 |\n| Sin este análisis (solo se hace para npm) | 1 |\n",
		"- **Uso en el código:** Usa la función vulnerable. El código usa una función que el aviso señala como vulnerable.\n" +
			"  - Función vulnerable: zipObjectDeep\n  - Ubicaciones: src/lib/merge.js:12, src/routes/user.ts:3 y 3 más\n",
		"  - Llega por: express\n  - Ubicaciones: app.js:1\n",
		"- **Uso en el código:** No se vio uso (no significa que sea seguro). Solo las pruebas importan",
		"  - presente en producción — fuente: verifier",
	} {
		indexOrFail(t, md, want)
	}
	if n := strings.Count(md, "- **Uso en el código:**"); n != 4 {
		t.Errorf("usage of %d findings, want 4", n)
	}

	out := string(render(t, htmlFn(EN), scan))
	for _, want := range []string{
		`<tr><th scope="row">No use seen (this does not mean it is safe)</th><td class="num">1</td></tr>`,
		`<dt>Vulnerable function</dt><dd class="mono"><bdi>zipObjectDeep</bdi></dd>`,
		`<li class="mono"><bdi>src/<wbr>lib/<wbr>merge.js</bdi>:12</li>`,
		`<li>and 3 more</li>`,
		`<dt>Comes through</dt><dd class="mono"><bdi>express</bdi></dd>`,
		`<strong>Could not be determined.</strong> The code loads modules`,
		`<td>present in production</td>`,
	} {
		indexOrFail(t, out, want)
	}
}

// Other ecosystems and scans saved before usage existed show no trace of it.
func TestReportsWithoutUsage(t *testing.T) {
	fs := fixtureFindings()
	for i := range fs {
		fs[i].Usage = nil
	}
	scan := fullScan(t, fs, nil)
	for _, lang := range []Lang{ES, EN} {
		for name, fn := range map[string]writeFn{"md": markdownFn(lang), "html": htmlFn(lang)} {
			out := string(render(t, fn, scan))
			for _, k := range []string{kUsage, kUsageTitle, kUsageNote, kUsageNotAnalyzed} {
				if strings.Contains(out, catalogs[lang][k]) {
					t.Errorf("%s %s: contains %q", lang, name, catalogs[lang][k])
				}
			}
		}
	}
}

func TestUsageEscapesHostileText(t *testing.T) {
	const file = "~~~ a|b/`x`/[y](http://z)/<img src=x onerror=1>/&lt;q\"'.js"
	const name = "f\n# h | `c` [l](https://e) <script>\r\n- x"
	f := fixtureFindings()[3]
	f.Usage = &findings.Usage{State: findings.FunctionUsed, Function: name, Via: name,
		Locations: []findings.UsageLocation{{File: file, Line: 7}}}
	scan := newScan(t, []findings.Finding{f}, nil)

	md := string(render(t, markdownFn(ES), scan))
	for _, want := range []string{
		"  - Ubicaciones: " + `\~\~\~ a\|b/` + "\\`x\\`" + `/\[y\]\(hxxp://z\)/&lt;img src=x onerror=1&gt;/&amp;lt;q"'.js:7` + "\n",
		"  - Función vulnerable: f " + `\# h \| ` + "\\`c\\`" + ` \[l\]\(hxxps://e\) &lt;script&gt; - x` + "\n",
		"  - Llega por: f " + `\# h`,
	} {
		indexOrFail(t, md, want)
	}

	out := string(render(t, htmlFn(ES), scan))
	for _, leaked := range []string{"<img", "<script", `<q"`} {
		if strings.Contains(out, leaked) {
			t.Errorf("unescaped %q in the HTML report", leaked)
		}
	}
	indexOrFail(t, out, `&lt;img src=x onerror=1&gt;/<wbr>&amp;lt;q&#34;&#39;.js</bdi>:7</li>`)
	if strings.Contains(out, "href=\"http") {
		t.Error("a path became a link")
	}
}

func TestEvidenceKind(t *testing.T) {
	for _, c := range []struct {
		e    findings.Evidence
		want string
	}{
		{findings.Evidence{Kind: findings.Manifest}, "manifest"},
		{findings.Evidence{Kind: findings.Reachability, Detail: "produccion: a -> b"}, "present in production"},
		{findings.Evidence{Kind: findings.Reachability, Detail: verifier.ReasonDevOnly + ": a -> b"}, "development only"},
	} {
		if got := evidenceKind(catalogs[EN], c.e); got != c.want {
			t.Errorf("evidenceKind(%v) = %q, want %q", c.e, got, c.want)
		}
	}
}
