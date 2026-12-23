// Package reporter renders a scan's findings, attack paths, ATT&CK coverage
// and coverage gaps as JSON for machines and Markdown for people, in Spanish
// (the default) or English.
package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

const (
	textNone   = "—"
	dateLayout = "2006-01-02 15:04:05 UTC"
)

// severityOrder lists severities from most to least urgent.
var severityOrder = []findings.Severity{
	findings.Critical, findings.High, findings.Medium,
	findings.Low, findings.None, findings.Unknown,
}

var statusOrder = []findings.Status{
	findings.Candidate, findings.Supported, findings.Unsupported,
}

var frameworkOrder = []findings.Framework{
	findings.CWE, findings.CAPEC, findings.ATTACK, findings.OWASP,
}

var frameworkLabels = map[findings.Framework]string{
	findings.CWE:    "CWE",
	findings.CAPEC:  "CAPEC",
	findings.ATTACK: "ATT&CK",
	findings.OWASP:  "OWASP",
}

type summary struct {
	Total      int                       `json:"total"`
	BySeverity map[findings.Severity]int `json:"by_severity"`
	ByStatus   map[findings.Status]int   `json:"by_status"`
	KEV        int                       `json:"kev"`
}

type report struct {
	Language   Lang                   `json:"language"`
	Disclaimer string                 `json:"disclaimer"`
	Target     string                 `json:"target"`
	Scope      string                 `json:"scope"`
	StartedAt  time.Time              `json:"started_at"`
	Summary    summary                `json:"summary"`
	Findings   []findings.Finding     `json:"findings"`
	Paths      []graph.AttackPath     `json:"paths"`
	Coverage   *orchestrator.Coverage `json:"coverage"`
	Gaps       []findings.Gap         `json:"gaps"`
}

func build(scan *orchestrator.Scan, lang Lang) (report, map[string]string, error) {
	if lang == "" {
		lang = ES
	}
	texts, err := catalog(lang)
	if err != nil {
		return report{}, nil, err
	}
	if scan == nil {
		return report{}, nil, fmt.Errorf("nil scan")
	}
	if scan.Findings == nil {
		return report{}, nil, fmt.Errorf("scan %q: nil findings", scan.ID)
	}
	all := scan.Findings.All()
	sortFindings(all)
	s := summary{
		Total:      len(all),
		BySeverity: make(map[findings.Severity]int, len(severityOrder)),
		ByStatus:   make(map[findings.Status]int, len(statusOrder)),
	}
	for _, sev := range severityOrder {
		s.BySeverity[sev] = 0
	}
	for _, st := range statusOrder {
		s.ByStatus[st] = 0
	}
	for _, f := range all {
		s.BySeverity[f.Severity]++
		s.ByStatus[f.Status]++
		if f.Score.KEV {
			s.KEV++
		}
	}
	paths := scan.Paths
	if paths == nil {
		paths = []graph.AttackPath{}
	}
	return report{
		Language:   lang,
		Disclaimer: strings.TrimPrefix(disclaimer(texts, all), "> "),
		Target:     scan.Target,
		Scope:      scan.Scope,
		StartedAt:  scan.StartedAt.UTC(),
		Summary:    s,
		Findings:   all,
		Paths:      paths,
		Coverage:   scan.Coverage,
		Gaps:       scan.Findings.Gaps(),
	}, texts, nil
}

func severityRank(s findings.Severity) int {
	for i, v := range severityOrder {
		if v == s {
			return i
		}
	}
	return len(severityOrder)
}

// priorityOf returns the finding's priority, or -1 when it has none, so that
// unprioritized findings sort last.
func priorityOf(f findings.Finding) float64 {
	p := f.Score.Priority
	if p <= 0 || math.IsNaN(p) {
		return -1
	}
	return p
}

// sortFindings puts unsupported findings last, then orders by priority
// (highest first, unprioritized last), severity (critical first),
// vulnerability ID, package and finally finding ID so the order is total.
func sortFindings(all []findings.Finding) {
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if ua, ub := a.Status == findings.Unsupported, b.Status == findings.Unsupported; ua != ub {
			return ub
		}
		if pa, pb := priorityOf(a), priorityOf(b); pa != pb {
			return pa > pb
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.VulnID != b.VulnID {
			return a.VulnID < b.VulnID
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
}

func write(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

// WriteJSON writes the report in Spanish; see WriteJSONLang.
func WriteJSON(w io.Writer, scan *orchestrator.Scan) error {
	return WriteJSONLang(w, scan, ES)
}

// WriteJSONLang writes the scan report as two-space-indented JSON with a
// trailing newline. Keys are always English; only the readable texts follow
// lang. Findings follow the same order as the Markdown report.
func WriteJSONLang(w io.Writer, scan *orchestrator.Scan, lang Lang) error {
	r, _, err := build(scan, lang)
	if err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	if err := write(w, append(data, '\n')); err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	return nil
}

var markdownEscaper = strings.NewReplacer(
	`\`, `\\`,
	"&", "&amp;",
	"~", `\~`,
	"|", `\|`,
	"`", "\\`",
	"<", "&lt;",
	">", "&gt;",
	"[", `\[`,
	"]", `\]`,
	"(", `\(`,
	")", `\)`,
	"!", `\!`,
	"*", `\*`,
	"_", `\_`,
	"#", `\#`,
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
)

// Patterns of the text GFM turns into links with no markup ("extended
// autolinks"). They run on already escaped text, so "_" may appear as "\_".
var (
	urlScheme   = regexp.MustCompile(`(?i)(h)tt(ps?://)`)
	otherScheme = regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}])(mailto|xmpp|javascript|ftp|file):`)
	wwwPrefix   = regexp.MustCompile(`(?i)(www)\.([\p{L}\p{N}\\_-])`)
	// GFM only links an address whose domain has a dot and ends in a letter,
	// so "pkg@1.2.3" and "@scope/pkg" are left alone.
	emailAt = regexp.MustCompile(`([\p{L}\p{N}.+_-])@((?:[\p{L}\p{N}\\_-]+\.)+[\p{L}\p{N}\\_-]*\p{L})`)
)

// escape makes third-party text render as literal text inside one table cell
// or list item: backslashes, pipes, backticks and the emphasis, strikethrough,
// heading, image and link characters (* _ ~ # ! [ ] ( )) are backslash-escaped;
// &, < and > become entities, so no raw HTML, <url> autolink or entity written
// in the text survives; and line breaks are flattened to spaces.
//
// Bare links are defanged the usual security-report way, so no viewer
// autolinks them: http:// and https://, in any case, become hxxp:// and
// hxxps://; the ":" of mailto:, xmpp:, javascript:, ftp: and file: becomes
// "[:]"; the dot of "www." becomes "[.]"; and the "@" of an e-mail address
// becomes "[@]". The brackets are emitted escaped, so they render literally.
func escape(s string) string {
	s = markdownEscaper.Replace(s)
	s = urlScheme.ReplaceAllString(s, "${1}xx${2}")
	s = otherScheme.ReplaceAllString(s, `${1}${2}\[:\]`)
	s = wwwPrefix.ReplaceAllString(s, `${1}\[.\]${2}`)
	return emailAt.ReplaceAllString(s, `${1}\[@\]${2}`)
}

func orNone(s string) string {
	if s == "" {
		return textNone
	}
	return escape(s)
}

func packageRef(f findings.Finding) string {
	return escape(rawPackageRef(f))
}

// rawPackageRef is the unescaped "package@version" label of a finding.
func rawPackageRef(f findings.Finding) string {
	name := f.Package
	if name == "" {
		name = f.ComponentID
	}
	if f.Version == "" {
		return name
	}
	return name + "@" + f.Version
}

func severityLabel(texts map[string]string, s findings.Severity) string {
	if k, ok := severityKeys[s]; ok {
		return texts[k]
	}
	return escape(string(s))
}

func statusLabel(texts map[string]string, s findings.Status) string {
	if k, ok := statusKeys[s]; ok {
		return texts[k]
	}
	return escape(string(s))
}

func formatPriority(p float64) string {
	if p <= 0 || math.IsNaN(p) {
		return textNone
	}
	return fmt.Sprintf("%.1f", p)
}

func formatCVSS(s findings.Score) string {
	return cvssText(s, escape)
}

// cvssText formats the score and vector, passing the vector through esc.
func cvssText(s findings.Score, esc func(string) string) string {
	v := textNone
	if s.CVSS > 0 && !math.IsNaN(s.CVSS) {
		v = fmt.Sprintf("%.1f", s.CVSS)
	}
	if s.CVSSVector != "" {
		v += " (" + esc(s.CVSSVector) + ")"
	}
	return v
}

func formatEPSS(e float64) string {
	if e <= 0 || math.IsNaN(e) {
		return textNone
	}
	return fmt.Sprintf("%.2f %%", e*100)
}

func formatTechnique(t findings.Technique) string {
	if t.Name == "" {
		return escape(t.ID)
	}
	return escape(t.ID) + " (" + escape(t.Name) + ")"
}

// markdown accumulates the report; its helpers keep the section code short.
type markdown struct {
	b     bytes.Buffer
	texts map[string]string
}

func (m *markdown) line(format string, args ...any) {
	fmt.Fprintf(&m.b, format+"\n", args...)
}

func (m *markdown) t(key string) string { return m.texts[key] }

func (m *markdown) finding(n int, f findings.Finding) {
	m.line("### %d. %s — %s", n, packageRef(f), escape(f.VulnID))
	m.line("")
	aliases := textNone
	if len(f.Aliases) > 0 {
		escaped := make([]string, len(f.Aliases))
		for k, a := range f.Aliases {
			escaped[k] = escape(a)
		}
		aliases = strings.Join(escaped, ", ")
	}
	kev := m.t(kKEVNo)
	if f.Score.KEV {
		kev = "**" + m.t(kKEVYes) + "**"
	}
	m.line("- **%s:** %s", m.t(kAliases), aliases)
	m.line("- **%s:** %s", m.t(kFindingSummary), orNone(f.Summary))
	m.line("- **%s:** %s", m.t(kSeverity), severityLabel(m.texts, f.Severity))
	m.line("- **%s:** %s", m.t(kPriority), formatPriority(f.Score.Priority))
	m.line("- **%s:** %s", m.t(kCVSS), formatCVSS(f.Score))
	m.line("- **%s:** %s", m.t(kEPSS), formatEPSS(f.Score.EPSS))
	m.line("- **%s:** %s", m.t(kKEV), kev)
	m.line("- **%s:** %s", m.t(kStatus), statusLabel(m.texts, f.Status))
	m.usage(f.Usage)
	m.validation(f.Validation)
	m.techniques(f.Techniques)
	m.line("- **%s:**", m.t(kEvidence))
	for _, e := range f.Evidence {
		marker := ""
		if e.Kind == findings.Model {
			marker = "**[" + m.t(kModelOpinion) + "]** "
		}
		m.line("  - %s%s — %s: %s — %s: %s", marker, escape(evidenceKind(m.texts, e)),
			m.t(kSource), orNone(e.Source), m.t(kDetail), orNone(e.Detail))
	}
	m.line("")
}

func (m *markdown) techniques(ts []findings.Technique) {
	if len(ts) == 0 {
		m.line("- **%s:** %s", m.t(kTechniques), textNone)
		return
	}
	byFramework := map[findings.Framework][]string{}
	var unknown []findings.Framework
	for _, t := range ts {
		if _, ok := frameworkLabels[t.Framework]; !ok && len(byFramework[t.Framework]) == 0 {
			unknown = append(unknown, t.Framework)
		}
		byFramework[t.Framework] = append(byFramework[t.Framework], formatTechnique(t))
	}
	sort.Slice(unknown, func(i, j int) bool { return unknown[i] < unknown[j] })
	m.line("- **%s:**", m.t(kTechniques))
	for _, fw := range append(append([]findings.Framework(nil), frameworkOrder...), unknown...) {
		items := byFramework[fw]
		if len(items) == 0 {
			continue
		}
		name, ok := frameworkLabels[fw]
		if !ok {
			name = escape(string(fw))
		}
		m.line("  - %s: %s", name, strings.Join(items, ", "))
	}
}

func (m *markdown) paths(paths []graph.AttackPath, byID map[string]findings.Finding) {
	m.line("%s", m.t(kPaths))
	m.line("")
	if len(paths) == 0 {
		m.line("%s", m.t(kNoPaths))
		m.line("")
		return
	}
	for i, p := range paths {
		m.line("### %s %d — %s: %s", m.t(kPath), i+1, m.t(kPriority), formatPriority(p.Priority))
		m.line("")
		states := make([]string, len(p.States))
		for k, s := range p.States {
			states[k] = escape(s)
		}
		m.line("- **%s:** %s", m.t(kStates), strings.Join(states, " → "))
		for k, e := range p.Steps {
			ref := orNone(e.Attrs["finding"])
			if f, ok := byID[e.Attrs["finding"]]; ok {
				ref = packageRef(f) + " — " + escape(f.VulnID)
			}
			m.line("  %d. %s → %s — %s: %s — %s: %s", k+1, escape(e.From), escape(e.To),
				m.t(kTechnique), orNone(e.Attrs["technique"]), m.t(kFinding), ref)
		}
		m.line("")
	}
}

func (m *markdown) coverage(c *orchestrator.Coverage) {
	m.line("%s", m.t(kCoverage))
	m.line("")
	if c == nil {
		m.line("%s", m.t(kNoCoverage))
		m.line("")
		return
	}
	m.line("| %s | %s | %s | %s |", m.t(kTacticCol), m.t(kNameCol), m.t(kReviewedCol), m.t(kCountCol))
	m.line("| --- | --- | --- | ---: |")
	for _, tc := range c.Tactics {
		reviewed := m.t(kNo)
		if tc.Reviewed {
			reviewed = m.t(kYes)
		}
		m.line("| %s | %s | %s | %d |", escape(tc.ID), escape(tc.Name), reviewed, tc.Findings)
	}
	m.line("")
}

// WriteMarkdown writes the report in Spanish; see WriteMarkdownLang.
func WriteMarkdown(w io.Writer, scan *orchestrator.Scan) error {
	return WriteMarkdownLang(w, scan, ES)
}

// WriteMarkdownLang writes a human-readable report in lang (Spanish when
// empty). The date comes from scan.StartedAt so the output is reproducible.
func WriteMarkdownLang(w io.Writer, scan *orchestrator.Scan, lang Lang) error {
	r, texts, err := build(scan, lang)
	if err != nil {
		return fmt.Errorf("write markdown report: %w", err)
	}
	m := &markdown{texts: texts}

	m.line("%s", m.t(kTitle))
	m.line("")
	m.line("- **%s:** %s", m.t(kTarget), orNone(r.Target))
	m.line("- **%s:** %s", m.t(kScope), orNone(r.Scope))
	m.line("- **%s:** %s", m.t(kDate), r.StartedAt.Format(dateLayout))
	m.line("")
	m.line("%s", disclaimer(texts, r.Findings))
	m.line("")

	m.line("%s", m.t(kSummary))
	m.line("")
	m.line("| %s | %s |", m.t(kSeverityCol), m.t(kCountCol))
	m.line("| --- | ---: |")
	for _, sev := range severityOrder {
		m.line("| %s | %d |", severityLabel(texts, sev), r.Summary.BySeverity[sev])
	}
	m.line("| %s | %d |", m.t(kTotal), r.Summary.Total)
	m.line("")
	m.line("- **%s:** %d", m.t(kKEVCount), r.Summary.KEV)
	m.line("- **%s:** %d", m.t(kStatusSupporteds), r.Summary.ByStatus[findings.Supported])
	m.line("- **%s:** %d", m.t(kStatusCandidates), r.Summary.ByStatus[findings.Candidate])
	m.line("- **%s:** %d", m.t(kStatusUnsupports), r.Summary.ByStatus[findings.Unsupported])
	m.line("")

	m.usageSummary(r.Findings)
	m.validationSummary(r.Findings)

	var active, discarded []findings.Finding
	byID := make(map[string]findings.Finding, len(r.Findings))
	for _, f := range r.Findings {
		byID[f.ID] = f
		if f.Status == findings.Unsupported {
			discarded = append(discarded, f)
		} else {
			active = append(active, f)
		}
	}

	m.line("%s", m.t(kFindings))
	m.line("")
	if len(active) == 0 {
		m.line("%s", m.t(kNoFindings))
		m.line("")
	}
	for i, f := range active {
		m.finding(i+1, f)
	}

	m.paths(r.Paths, byID)
	m.coverage(r.Coverage)

	m.line("%s", m.t(kNotAssessed))
	m.line("")
	if len(r.Gaps) == 0 {
		m.line("%s", m.t(kNoGaps))
	} else {
		m.line("| %s | %s | %s |", m.t(kComponentCol), m.t(kAgentCol), m.t(kReasonCol))
		m.line("| --- | --- | --- |")
		for _, g := range r.Gaps {
			m.line("| %s | %s | %s |", escape(g.ComponentID), escape(g.Agent), escape(g.Reason))
		}
	}
	m.line("")

	m.line("%s", m.t(kDiscarded))
	m.line("")
	if len(discarded) == 0 {
		m.line("%s", m.t(kNoDiscarded))
	} else {
		m.line("%s", m.t(kDiscardedNote))
		m.line("")
		for i, f := range discarded {
			m.finding(i+1, f)
		}
	}

	out := bytes.TrimRight(m.b.Bytes(), "\n")
	if err := write(w, append(out, '\n')); err != nil {
		return fmt.Errorf("write markdown report: %w", err)
	}
	return nil
}
