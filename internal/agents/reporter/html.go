package reporter

import (
	"bytes"
	_ "embed"
	"fmt"
	"html"
	"html/template"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

//go:embed report.html.tmpl
var htmlSource string

// htmlCard is what the "finding" sub-template receives: the shared texts
// plus one finding.
type htmlCard struct {
	View    htmlView
	Finding htmlFinding
}

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"pair":      func(v htmlView, f htmlFinding) htmlCard { return htmlCard{View: v, Finding: f} },
	"breakable": breakable,
	"idList":    idList,
}).Parse(htmlSource))

// breakable escapes a package reference and lets the browser wrap it only at
// its separators: after ':' and '/' and before the '@' of the version. Without
// these hints a long Maven coordinate either overflows the table or, with
// overflow-wrap, is cut in the middle of a name.
func breakable(s string) template.HTML {
	var b strings.Builder
	for i, r := range s {
		if r == '@' && i > 0 {
			b.WriteString("<wbr>")
		}
		b.WriteString(template.HTMLEscapeString(string(r)))
		if r == ':' || r == '/' {
			b.WriteString("<wbr>")
		}
	}
	return template.HTML(b.String())
}

// idList splits a ", "-joined list of identifiers so each one can be kept on a
// single line while the list still wraps between them.
func idList(s string) []string { return strings.Split(s, ", ") }

// Only well-formed ATT&CK identifiers become links, so third-party text can
// never choose where a link points.
var (
	attackTechniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	attackTacticID    = regexp.MustCompile(`^TA[0-9]{4}$`)
)

const attackSite = "https://attack.mitre.org/"

func techniqueURL(id string) string {
	if !attackTechniqueID.MatchString(id) {
		return ""
	}
	return attackSite + "techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

func tacticURL(id string) string {
	if !attackTacticID.MatchString(id) {
		return ""
	}
	return attackSite + "tactics/" + id + "/"
}

// catalogHTML turns a trusted catalog text written for Markdown into HTML:
// heading and quote markers are dropped and **bold** becomes <strong>.
func catalogHTML(s string) template.HTML {
	s = strings.TrimLeft(s, "#")
	s = strings.TrimPrefix(strings.TrimSpace(s), "> ")
	parts := strings.Split(html.EscapeString(s), "**")
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			if i%2 == 1 {
				b.WriteString("<strong>")
			} else {
				b.WriteString("</strong>")
			}
		}
		b.WriteString(p)
	}
	if len(parts)%2 == 0 {
		b.WriteString("</strong>")
	}
	return template.HTML(b.String())
}

func severityClass(s findings.Severity) string {
	if _, ok := severityKeys[s]; ok {
		return "sev-" + string(s)
	}
	return "sev-unknown"
}

func plainSeverity(texts map[string]string, s findings.Severity) string {
	if k, ok := severityKeys[s]; ok {
		return texts[k]
	}
	return string(s)
}

func plainStatus(texts map[string]string, s findings.Status) string {
	if k, ok := statusKeys[s]; ok {
		return texts[k]
	}
	return string(s)
}

func identity(s string) string { return s }

type htmlSeverity struct {
	Class, Label string
	Count, KEV   int
}

type htmlTechnique struct {
	ID, Name, URL string
}

type htmlFramework struct {
	Name  string
	Items []htmlTechnique
}

type htmlEvidence struct {
	Kind, Source, Detail string
	Model                bool
}

type htmlFinding struct {
	N                    int
	Anchor               string
	Ref, VulnID, Summary string
	Aliases, CVEs        string
	Severity             htmlSeverity
	Priority, CVSS, EPSS string
	Score                string
	KEV                  bool
	Status, StatusClass  string
	Model                bool
	Techniques           []htmlFramework
	Evidence             []htmlEvidence
	Usage                *usageText
	Validation           *validationText
	Discarded            bool
}

type htmlStep struct {
	N                   int
	From, To            string
	Technique, TechURL  string
	Finding, FindingRef string
}

type htmlPath struct {
	N        int
	Priority string
	States   string
	Steps    []htmlStep
}

type htmlTactic struct {
	ID, Name, URL string
	Reviewed      bool
	Findings      int
}

type htmlView struct {
	Lang       Lang
	T          map[string]template.HTML
	ScanID     string
	Target     string
	Scope      string
	Date       string
	Severities []htmlSeverity
	Total      int
	KEV        int
	Supported  int
	Candidates int
	Unsupports int
	Risk       htmlSeverity
	Totals     template.HTML
	Active     []htmlFinding
	Discarded  []htmlFinding
	Paths      []htmlPath
	Coverage   []htmlTactic
	HasCover   bool
	Gaps       []findings.Gap
	Usage      []usageCount
	Validation []usageCount
}

func htmlTechniques(ts []findings.Technique) []htmlFramework {
	byFramework := map[findings.Framework][]htmlTechnique{}
	var unknown []findings.Framework
	for _, t := range ts {
		if _, ok := frameworkLabels[t.Framework]; !ok && len(byFramework[t.Framework]) == 0 {
			unknown = append(unknown, t.Framework)
		}
		item := htmlTechnique{ID: t.ID, Name: t.Name}
		if t.Framework == findings.ATTACK {
			item.URL = techniqueURL(t.ID)
		}
		byFramework[t.Framework] = append(byFramework[t.Framework], item)
	}
	sort.Slice(unknown, func(i, j int) bool { return unknown[i] < unknown[j] })
	var out []htmlFramework
	for _, fw := range append(append([]findings.Framework(nil), frameworkOrder...), unknown...) {
		items := byFramework[fw]
		if len(items) == 0 {
			continue
		}
		name, ok := frameworkLabels[fw]
		if !ok {
			name = string(fw)
		}
		out = append(out, htmlFramework{Name: name, Items: items})
	}
	return out
}

func newHTMLFinding(texts map[string]string, n int, f findings.Finding, discarded bool) htmlFinding {
	prefix := "f"
	if discarded {
		prefix = "d"
	}
	h := htmlFinding{
		N:      n,
		Anchor: fmt.Sprintf("%s%d", prefix, n),
		Ref:    rawPackageRef(f),
		VulnID: f.VulnID,
		Summary: func() string {
			if f.Summary == "" {
				return textNone
			}
			return f.Summary
		}(),
		Aliases:     textNone,
		Severity:    htmlSeverity{Class: severityClass(f.Severity), Label: plainSeverity(texts, f.Severity)},
		Priority:    formatPriority(f.Score.Priority),
		CVSS:        cvssText(f.Score, identity),
		Score:       cvssText(findings.Score{CVSS: f.Score.CVSS}, identity),
		CVEs:        textNone,
		EPSS:        formatEPSS(f.Score.EPSS),
		KEV:         f.Score.KEV,
		Status:      plainStatus(texts, f.Status),
		StatusClass: "st-" + string(f.Status),
		Techniques:  htmlTechniques(f.Techniques),
		Usage:       newUsageText(texts, f.Usage),
		Validation:  newValidationText(texts, f.Validation),
		Discarded:   discarded,
	}
	if len(f.Aliases) > 0 {
		h.Aliases = strings.Join(f.Aliases, ", ")
	}
	if cves := cveAliases(f.Aliases); len(cves) > 0 {
		h.CVEs = strings.Join(cves, ", ")
	}
	for _, e := range f.Evidence {
		ev := htmlEvidence{Kind: evidenceKind(texts, e), Source: orDash(e.Source), Detail: orDash(e.Detail), Model: e.Kind == findings.Model}
		h.Model = h.Model || ev.Model
		h.Evidence = append(h.Evidence, ev)
	}
	return h
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// cveAliases keeps the aliases that are CVE identifiers, in their order.
func cveAliases(aliases []string) []string {
	var out []string
	for _, a := range aliases {
		if cveID.MatchString(a) {
			out = append(out, a)
		}
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return textNone
	}
	return s
}

// overallRisk is the highest known severity among active findings; Unknown
// only wins when nothing rated exists, and None when there is nothing at all.
func overallRisk(texts map[string]string, active []findings.Finding) htmlSeverity {
	risk := findings.None
	for _, sev := range []findings.Severity{findings.Critical, findings.High, findings.Medium, findings.Low, findings.Unknown} {
		found := false
		for _, f := range active {
			if f.Severity == sev {
				found = true
				break
			}
		}
		if found {
			risk = sev
			break
		}
	}
	return htmlSeverity{Class: severityClass(risk), Label: plainSeverity(texts, risk)}
}

func buildHTMLView(scan *orchestrator.Scan, lang Lang) (htmlView, error) {
	r, texts, err := build(scan, lang)
	if err != nil {
		return htmlView{}, err
	}
	v := htmlView{
		Lang:       r.Language,
		T:          make(map[string]template.HTML, len(texts)),
		ScanID:     orDash(scan.ID),
		Target:     orDash(r.Target),
		Scope:      orDash(r.Scope),
		Date:       r.StartedAt.Format(dateLayout),
		Total:      r.Summary.Total,
		KEV:        r.Summary.KEV,
		Supported:  r.Summary.ByStatus[findings.Supported],
		Candidates: r.Summary.ByStatus[findings.Candidate],
		Unsupports: r.Summary.ByStatus[findings.Unsupported],
		Gaps:       r.Gaps,
		Usage:      countUsage(texts, r.Findings),
		Validation: countValidations(texts, r.Findings),
	}
	for k, s := range texts {
		v.T[k] = catalogHTML(s)
	}
	v.T[kDisclaimer] = catalogHTML(disclaimer(texts, r.Findings))
	kevBySeverity := map[findings.Severity]int{}
	for _, f := range r.Findings {
		if f.Score.KEV {
			kevBySeverity[f.Severity]++
		}
	}
	for _, sev := range severityOrder {
		v.Severities = append(v.Severities, htmlSeverity{
			Class: severityClass(sev), Label: plainSeverity(texts, sev),
			Count: r.Summary.BySeverity[sev], KEV: kevBySeverity[sev],
		})
	}
	v.Totals = catalogHTML(fmt.Sprintf(texts[kSummaryTotals],
		r.Summary.Total, r.Summary.Total-v.Unsupports, v.Unsupports, r.Summary.KEV))

	var active []findings.Finding
	byID := make(map[string]findings.Finding, len(r.Findings))
	for _, f := range r.Findings {
		byID[f.ID] = f
		if f.Status == findings.Unsupported {
			v.Discarded = append(v.Discarded, newHTMLFinding(texts, len(v.Discarded)+1, f, true))
		} else {
			active = append(active, f)
			v.Active = append(v.Active, newHTMLFinding(texts, len(v.Active)+1, f, false))
		}
	}
	v.Risk = overallRisk(texts, active)

	for i, p := range r.Paths {
		hp := htmlPath{N: i + 1, Priority: formatPriority(p.Priority), States: strings.Join(p.States, " → ")}
		for k, e := range p.Steps {
			st := htmlStep{N: k + 1, From: e.From, To: e.To, Technique: orDash(e.Attrs["technique"]),
				TechURL: techniqueURL(e.Attrs["technique"]), Finding: orDash(e.Attrs["finding"])}
			if f, ok := byID[e.Attrs["finding"]]; ok {
				st.Finding = rawPackageRef(f) + " — " + f.VulnID
			}
			hp.Steps = append(hp.Steps, st)
		}
		v.Paths = append(v.Paths, hp)
	}

	if r.Coverage != nil {
		v.HasCover = true
		for _, tc := range r.Coverage.Tactics {
			v.Coverage = append(v.Coverage, htmlTactic{
				ID: tc.ID, Name: tc.Name, URL: tacticURL(tc.ID), Reviewed: tc.Reviewed, Findings: tc.Findings,
			})
		}
	}
	return v, nil
}

// WriteHTML writes a self-contained, offline HTML report in lang (Spanish
// when empty): styles and logo are inline, there is no script, and the only
// URLs are informative links to attack.mitre.org.
func WriteHTML(w io.Writer, scan *orchestrator.Scan, lang Lang) error {
	v, err := buildHTMLView(scan, lang)
	if err != nil {
		return fmt.Errorf("write html report: %w", err)
	}
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, v); err != nil {
		return fmt.Errorf("write html report: %w", err)
	}
	out := append(bytes.TrimRight(b.Bytes(), "\n"), '\n')
	if err := write(w, out); err != nil {
		return fmt.Errorf("write html report: %w", err)
	}
	return nil
}
