// Package reporter renders a scan's findings and coverage gaps as JSON for
// machines and Markdown (in Spanish) for people.
package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Miguel7293/PiM-/internal/findings"
	"github.com/Miguel7293/PiM-/internal/orchestrator"
)

// Fixed report texts, grouped so they can be translated later.
const (
	textTitle          = "# Informe de vulnerabilidades"
	textTarget         = "Objetivo"
	textScope          = "Alcance autorizado"
	textDate           = "Fecha"
	textDisclaimer     = "> **Aviso:** los hallazgos de este informe son **potenciales**: se basan en manifiestos, avisos públicos y rangos de versiones, y no han sido confirmados mediante explotación."
	textSummary        = "## Resumen"
	textSeverityCol    = "Severidad"
	textCountCol       = "Hallazgos"
	textTotal          = "**Total**"
	textFindings       = "## Hallazgos"
	textNoFindings     = "No se encontraron vulnerabilidades conocidas **en lo evaluado**. Consulte la sección «No evaluado» para los componentes que no se pudieron analizar."
	textAliases        = "Alias"
	textFindingSummary = "Resumen"
	textSeverity       = "Severidad"
	textStatus         = "Estado"
	textEvidence       = "Evidencias"
	textSource         = "fuente"
	textDetail         = "detalle"
	textModelOpinion   = "⚠ opinión del modelo"
	textNotAssessed    = "## No evaluado"
	textComponentCol   = "Componente"
	textAgentCol       = "Agente"
	textReasonCol      = "Motivo"
	textNoGaps         = "Todos los componentes fueron evaluados; no hay elementos sin evaluar."
	textNone           = "—"
	dateLayout         = "2006-01-02 15:04:05 UTC"
)

// severityOrder lists severities from most to least urgent.
var severityOrder = []findings.Severity{
	findings.Critical, findings.High, findings.Medium,
	findings.Low, findings.None, findings.Unknown,
}

var statusOrder = []findings.Status{
	findings.Candidate, findings.Supported, findings.Unsupported,
}

var severityLabels = map[findings.Severity]string{
	findings.Critical: "Crítica",
	findings.High:     "Alta",
	findings.Medium:   "Media",
	findings.Low:      "Baja",
	findings.None:     "Ninguna",
	findings.Unknown:  "Desconocida",
}

var statusLabels = map[findings.Status]string{
	findings.Candidate:   "candidato",
	findings.Supported:   "respaldado",
	findings.Unsupported: "no respaldado",
}

type summary struct {
	Total      int                       `json:"total"`
	BySeverity map[findings.Severity]int `json:"by_severity"`
	ByStatus   map[findings.Status]int   `json:"by_status"`
}

type report struct {
	Target    string             `json:"target"`
	Scope     string             `json:"scope"`
	StartedAt time.Time          `json:"started_at"`
	Summary   summary            `json:"summary"`
	Findings  []findings.Finding `json:"findings"`
	Gaps      []findings.Gap     `json:"gaps"`
}

func build(scan *orchestrator.Scan) (report, error) {
	if scan == nil {
		return report{}, fmt.Errorf("nil scan")
	}
	if scan.Findings == nil {
		return report{}, fmt.Errorf("scan %q: nil findings", scan.ID)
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
	}
	return report{
		Target:    scan.Target,
		Scope:     scan.Scope,
		StartedAt: scan.StartedAt.UTC(),
		Summary:   s,
		Findings:  all,
		Gaps:      scan.Findings.Gaps(),
	}, nil
}

func severityRank(s findings.Severity) int {
	for i, v := range severityOrder {
		if v == s {
			return i
		}
	}
	return len(severityOrder)
}

// sortFindings orders by severity (critical first), package, vulnerability ID
// and finally finding ID so the order is total.
func sortFindings(all []findings.Finding) {
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.VulnID != b.VulnID {
			return a.VulnID < b.VulnID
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

// WriteJSON writes the scan report as two-space-indented JSON with a trailing
// newline. Findings follow the same order as the Markdown report.
func WriteJSON(w io.Writer, scan *orchestrator.Scan) error {
	r, err := build(scan)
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
	"|", `\|`,
	"`", "\\`",
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
)

// escape neutralizes third-party text so it cannot break tables or inject
// formatting; line breaks are flattened to spaces.
func escape(s string) string {
	return markdownEscaper.Replace(s)
}

func orNone(s string) string {
	if s == "" {
		return textNone
	}
	return escape(s)
}

func packageRef(f findings.Finding) string {
	name := f.Package
	if name == "" {
		name = f.ComponentID
	}
	if f.Version == "" {
		return escape(name)
	}
	return escape(name + "@" + f.Version)
}

func severityLabel(s findings.Severity) string {
	if l, ok := severityLabels[s]; ok {
		return l
	}
	return escape(string(s))
}

func statusLabel(s findings.Status) string {
	if l, ok := statusLabels[s]; ok {
		return l
	}
	return escape(string(s))
}

// WriteMarkdown writes a human-readable report in Spanish. The date comes from
// scan.StartedAt so the output is reproducible.
func WriteMarkdown(w io.Writer, scan *orchestrator.Scan) error {
	r, err := build(scan)
	if err != nil {
		return fmt.Errorf("write markdown report: %w", err)
	}
	var b bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("%s", textTitle)
	line("")
	line("- **%s:** %s", textTarget, orNone(r.Target))
	line("- **%s:** %s", textScope, orNone(r.Scope))
	line("- **%s:** %s", textDate, r.StartedAt.Format(dateLayout))
	line("")
	line("%s", textDisclaimer)
	line("")

	line("%s", textSummary)
	line("")
	line("| %s | %s |", textSeverityCol, textCountCol)
	line("| --- | ---: |")
	for _, sev := range severityOrder {
		line("| %s | %d |", severityLabels[sev], r.Summary.BySeverity[sev])
	}
	line("| %s | %d |", textTotal, r.Summary.Total)
	line("")

	line("%s", textFindings)
	line("")
	if len(r.Findings) == 0 {
		line("%s", textNoFindings)
		line("")
	}
	for i, f := range r.Findings {
		line("### %d. %s — %s", i+1, packageRef(f), escape(f.VulnID))
		line("")
		aliases := textNone
		if len(f.Aliases) > 0 {
			escaped := make([]string, len(f.Aliases))
			for k, a := range f.Aliases {
				escaped[k] = escape(a)
			}
			aliases = strings.Join(escaped, ", ")
		}
		line("- **%s:** %s", textAliases, aliases)
		line("- **%s:** %s", textFindingSummary, orNone(f.Summary))
		line("- **%s:** %s", textSeverity, severityLabel(f.Severity))
		line("- **%s:** %s", textStatus, statusLabel(f.Status))
		line("- **%s:**", textEvidence)
		for _, e := range f.Evidence {
			marker := ""
			if e.Kind == findings.Model {
				marker = "**[" + textModelOpinion + "]** "
			}
			line("  - %s%s — %s: %s — %s: %s", marker, escape(string(e.Kind)),
				textSource, orNone(e.Source), textDetail, orNone(e.Detail))
		}
		line("")
	}

	line("%s", textNotAssessed)
	line("")
	if len(r.Gaps) == 0 {
		line("%s", textNoGaps)
	} else {
		line("| %s | %s | %s |", textComponentCol, textAgentCol, textReasonCol)
		line("| --- | --- | --- |")
		for _, g := range r.Gaps {
			line("| %s | %s | %s |", escape(g.ComponentID), escape(g.Agent), escape(g.Reason))
		}
	}

	if err := write(w, b.Bytes()); err != nil {
		return fmt.Errorf("write markdown report: %w", err)
	}
	return nil
}
