package reporter

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
)

// pomReasons reads the reason codes from the source of PoM, which the report
// must not import, so a new one cannot be forgotten here.
func pomReasons(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, dir := range []string{"checks", "runner"} {
		found := 0
		pkgs, err := parser.ParseDir(token.NewFileSet(), filepath.Join("..", "..", "pom", dir),
			func(i fs.FileInfo) bool { return !strings.HasSuffix(i.Name(), "_test.go") }, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, pkg := range pkgs {
			ast.Inspect(pkg, func(n ast.Node) bool {
				spec, ok := n.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, name := range spec.Names {
					if !strings.HasPrefix(name.Name, "Reason") {
						continue
					}
					if i >= len(spec.Values) {
						t.Fatalf("%s: %s has no value", dir, name.Name)
					}
					lit, ok := spec.Values[i].(*ast.BasicLit)
					if !ok {
						t.Fatalf("%s: %s is not a literal", dir, name.Name)
					}
					code, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, code)
					found++
				}
				return true
			})
		}
		if found < 8 {
			t.Fatalf("found only %d reasons in %s: update this test", found, dir)
		}
	}
	slices.Sort(out)
	return out
}

func TestValidationTextsAreComplete(t *testing.T) {
	reasons := pomReasons(t)
	for lang, texts := range catalogs {
		var translated []string
		for k := range validationCatalogs[lang] {
			if reason, ok := strings.CutPrefix(k, validationReasonPrefix); ok {
				translated = append(translated, reason)
			}
		}
		slices.Sort(translated)
		if !slices.Equal(translated, reasons) {
			t.Errorf("%s: texts for %q, want %q", lang, translated, reasons)
		}
		for _, r := range validationOrder {
			if texts[validationStatePrefix+string(r)] == "" {
				t.Errorf("%s: result %q has no text", lang, r)
			}
		}
	}
	if got := catalogs[ES]["validation_state_refuted"]; got != "No ocurrió en las condiciones probadas (no significa que sea seguro)" {
		t.Errorf("refuted = %q", got)
	}
	if got := catalogs[EN]["validation_state_refuted"]; !strings.Contains(got, "does not mean it is safe") {
		t.Errorf("refuted = %q", got)
	}
}

func TestValidationNote(t *testing.T) {
	en := catalogs[EN]
	for _, c := range []struct {
		v          findings.Validation
		note, code string
	}{
		{findings.Validation{Result: findings.Confirmed}, en["validation_help_confirmed"], ""},
		{findings.Validation{Result: findings.Refuted}, en["validation_help_refuted"], ""},
		{findings.Validation{Result: findings.Inconclusive, Reason: "time_limit"}, en["validation_reason_time_limit"], ""},
		{findings.Validation{Result: findings.Inconclusive, Reason: "brand_new"}, en[kValidationReasonOther], "brand_new"},
		{findings.Validation{Result: findings.Inconclusive}, en[kValidationNoReason], ""},
	} {
		if note, code := validationNote(en, c.v); note != c.note || code != c.code {
			t.Errorf("validationNote(%+v) = %q, %q, want %q, %q", c.v, note, code, c.note, c.code)
		}
	}
}

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validatedFindings() []findings.Finding {
	fs := fixtureFindings()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("UTC-5", -5*3600))
	full := func(r findings.ValidationResult, reason string) *findings.Validation {
		return &findings.Validation{Result: r, Reason: reason, Check: "example-check", ImageDigest: testDigest,
			AuthorizedBy: "ana", At: &at, Detail: "control: HTTP 200, marker absent; check: no response"}
	}
	fs[0].Validation = full(findings.Confirmed, "")
	fs[1].Validation = full(findings.Refuted, "")
	fs[3].Validation = full(findings.Inconclusive, "check_missing")
	fs[4].Validation = full(findings.Inconclusive, "brand_new")
	return fs
}

func TestValidationInReports(t *testing.T) {
	scan := fullScan(t, validatedFindings(), fixtureGaps())
	md := string(render(t, markdownFn(ES), scan))
	facts := "  - Fecha: 2026-12-01 15:00:00 UTC\n  - Autorizado por: ana\n  - Prueba usada: example-check\n" +
		"  - Imagen: " + testDigest + "\n  - Detalle: control: HTTP 200, marker absent; check: no response\n"
	for _, want := range []string{
		"### Comprobaciones en una copia de la aplicación\n\n| Comprobación | Hallazgos |\n| --- | ---: |\n" +
			"| Confirmado en una copia de la aplicación | 1 |\n| No concluyente | 2 |\n" +
			"| No ocurrió en las condiciones probadas (no significa que sea seguro) | 1 |\n| Sin comprobar | 1 |\n",
		"- **Comprobación:** Confirmado en una copia de la aplicación. El efecto esperado de la vulnerabilidad se vio en la copia. Solo vale para esa imagen y esas condiciones.\n" + facts,
		"- **Comprobación:** No ocurrió en las condiciones probadas (no significa que sea seguro). El efecto",
		"- **Comprobación:** No concluyente. La copia no respondió por completo a la petición de comprobación. Solo vale",
		"  - Código del motivo: brand\\_new\n" + facts,
		"Solo se probaron, en una copia de la aplicación,",
	} {
		indexOrFail(t, md, want)
	}
	if strings.Contains(md, "no han sido confirmados") {
		t.Error("the notice says that nothing was tried")
	}

	out := string(render(t, htmlFn(EN), scan))
	for _, want := range []string{
		`<caption>Checks on a copy of the application</caption>`,
		`<tr><th scope="row">Inconclusive</th><td class="num">2</td></tr>`,
		`<strong>Did not happen under the tested conditions (this does not mean it is safe).</strong>`,
		`<dt>Reason code</dt><dd class="mono"><bdi>brand_new</bdi></dd>`,
		`<dt>Image</dt><dd class="mono"><bdi>` + testDigest + `</bdi></dd>`,
	} {
		indexOrFail(t, out, want)
	}
	if strings.Contains(out, "have not been confirmed") {
		t.Error("the notice says that nothing was tried")
	}
}

// A result adds text and nothing else: same order, statuses and priorities.
func TestValidationKeepsTheOrder(t *testing.T) {
	headings := func(fs []findings.Finding) (out []string) {
		for _, l := range strings.Split(string(render(t, markdownFn(EN), fullScan(t, fs, nil))), "\n") {
			for _, p := range []string{"### 1", "### 2", "### 3", "### 4", "- **Priority:**", "- **Status:**", "- **Severity:**"} {
				if strings.HasPrefix(l, p) {
					out = append(out, l)
				}
			}
		}
		return out
	}
	if a, b := headings(validatedFindings()), headings(fixtureFindings()); len(a) == 0 || !slices.Equal(a, b) {
		t.Errorf("with results:\n%q\nwithout:\n%q", a, b)
	}
}

func TestReportsWithoutValidation(t *testing.T) {
	scan := fullScan(t, fixtureFindings(), nil)
	for _, lang := range []Lang{ES, EN} {
		for name, fn := range map[string]writeFn{"md": markdownFn(lang), "html": htmlFn(lang)} {
			out := string(render(t, fn, scan))
			for _, k := range []string{kValidationTitle, kValidationNote, kValidationNone, kValidationScope} {
				if strings.Contains(out, catalogs[lang][k]) {
					t.Errorf("%s %s: contains %q", lang, name, catalogs[lang][k])
				}
			}
		}
	}
}

func TestValidationEscapesHostileText(t *testing.T) {
	const hostile = "~~~ a|b `x` [y](http://z) <img src=x onerror=1> &lt;q\"'_*\r\n# h\n- x"
	const inMarkdown = `\~\~\~ a\|b ` + "\\`x\\`" + ` \[y\]\(hxxp://z\) &lt;img src=x onerror=1&gt; &amp;lt;q"'\_\* \# h - x`
	const inHTML = `&lt;img src=x onerror=1&gt; &amp;lt;q&#34;&#39;_*`
	// Findings are validated when they are added, so the formats are called with
	// what a damaged database could hold.
	v := &findings.Validation{Result: findings.Inconclusive, Reason: hostile, Check: hostile, ImageDigest: hostile, AuthorizedBy: hostile, Detail: hostile}

	m := &markdown{texts: catalogs[ES]}
	m.validation(v)
	lines := strings.Split(strings.TrimSuffix(m.b.String(), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("%d lines, want 6:\n%s", len(lines), m.b.String())
	}
	for i, label := range []string{"Código del motivo", "Autorizado por", "Prueba usada", "Imagen", "Detalle"} {
		if want := "  - " + label + ": " + inMarkdown; lines[i+1] != want {
			t.Errorf("line = %q, want %q", lines[i+1], want)
		}
	}

	f := fixtureFindings()[3]
	f.Validation = v
	var b strings.Builder
	if err := htmlTemplate.ExecuteTemplate(&b, "finding", htmlCard{Finding: newHTMLFinding(catalogs[ES], 1, f, false)}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), inHTML); n != 5 {
		t.Errorf("escaped %d times, want 5", n)
	}
	for _, leaked := range []string{"<img", `<q"`, `href="http`} {
		if strings.Contains(b.String(), leaked) {
			t.Errorf("unescaped %q in the HTML report", leaked)
		}
	}
}
