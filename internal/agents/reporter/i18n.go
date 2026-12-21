package reporter

import (
	"fmt"

	"github.com/Miguel7293/PiM/internal/findings"
)

// Lang selects the language of the human-readable report texts.
type Lang string

const (
	ES Lang = "es"
	EN Lang = "en"
)

// Catalog keys. Every key must exist in every catalog (see TestCatalogParity).
const (
	kTitle            = "title"
	kTarget           = "target"
	kScope            = "scope"
	kDate             = "date"
	kDisclaimer       = "disclaimer"
	kSummary          = "summary"
	kSeverityCol      = "severity_col"
	kCountCol         = "count_col"
	kTotal            = "total"
	kKEVCount         = "kev_count"
	kFindings         = "findings"
	kNoFindings       = "no_findings"
	kAliases          = "aliases"
	kFindingSummary   = "finding_summary"
	kSeverity         = "severity"
	kPriority         = "priority"
	kCVSS             = "cvss"
	kEPSS             = "epss"
	kKEV              = "kev"
	kKEVYes           = "kev_yes"
	kKEVNo            = "kev_no"
	kStatus           = "status"
	kTechniques       = "techniques"
	kEvidence         = "evidence"
	kSource           = "source"
	kDetail           = "detail"
	kModelOpinion     = "model_opinion"
	kPaths            = "paths"
	kNoPaths          = "no_paths"
	kPath             = "path"
	kStates           = "states"
	kTechnique        = "technique"
	kFinding          = "finding"
	kCoverage         = "coverage"
	kNoCoverage       = "no_coverage"
	kTacticCol        = "tactic_col"
	kNameCol          = "name_col"
	kReviewedCol      = "reviewed_col"
	kYes              = "yes"
	kNo               = "no"
	kNotAssessed      = "not_assessed"
	kComponentCol     = "component_col"
	kAgentCol         = "agent_col"
	kReasonCol        = "reason_col"
	kNoGaps           = "no_gaps"
	kDiscarded        = "discarded"
	kDiscardedNote    = "discarded_note"
	kNoDiscarded      = "no_discarded"
	kSevCritical      = "sev_critical"
	kSevHigh          = "sev_high"
	kSevMedium        = "sev_medium"
	kSevLow           = "sev_low"
	kSevNone          = "sev_none"
	kSevUnknown       = "sev_unknown"
	kStatusCandidate  = "status_candidate"
	kStatusSupported  = "status_supported"
	kStatusUnsupport  = "status_unsupported"
	kStatusCandidates = "status_candidates"
	kStatusSupporteds = "status_supporteds"
	kStatusUnsupports = "status_unsupporteds"

	// Keys used only by the HTML report.
	kLanguage      = "language"
	kLanguageName  = "language_name"
	kRisk          = "risk"
	kRiskNote      = "risk_note"
	kContents      = "contents"
	kFrameworkCol  = "framework_col"
	kKindCol       = "kind_col"
	kStepCol       = "step_col"
	kStatesCol     = "states_col"
	kReviewed      = "reviewed"
	kNotReviewed   = "not_reviewed"
	kCoverageNote  = "coverage_note"
	kGeneratedBy   = "generated_by"
	kAttackLinkFor = "attack_link_for"
	kReportKicker  = "report_kicker"
	kAssessment    = "assessment_title"
	kAssessedAt    = "assessed_at"
	kSummaryTotals = "summary_totals"
	kKEVCol        = "kev_col"
	kOverview      = "overview"
	kPackageCol    = "package_col"
	kIDCol         = "id_col"
	kCVECol        = "cve_col"
	kTacticState   = "tactic_state"
)

var catalogs = map[Lang]map[string]string{
	ES: {
		kTitle:            "# Informe de vulnerabilidades",
		kTarget:           "Objetivo",
		kScope:            "Alcance autorizado",
		kDate:             "Fecha",
		kDisclaimer:       "> **Aviso:** los hallazgos de este informe son **potenciales**: se basan en manifiestos, avisos públicos y rangos de versiones, y no han sido confirmados mediante explotación.",
		kSummary:          "## Resumen ejecutivo",
		kSeverityCol:      "Severidad",
		kCountCol:         "Hallazgos",
		kTotal:            "**Total**",
		kKEVCount:         "Explotados activamente (KEV)",
		kFindings:         "## Hallazgos",
		kNoFindings:       "No se encontraron vulnerabilidades conocidas **en lo evaluado**. Consulte la sección \"No evaluado\" para los componentes que no se pudieron analizar.",
		kAliases:          "Alias",
		kFindingSummary:   "Resumen",
		kSeverity:         "Severidad",
		kPriority:         "Prioridad",
		kCVSS:             "CVSS",
		kEPSS:             "EPSS",
		kKEV:              "KEV",
		kKEVYes:           "sí, explotada activamente",
		kKEVNo:            "no consta",
		kStatus:           "Estado",
		kTechniques:       "Técnicas",
		kEvidence:         "Evidencias",
		kSource:           "fuente",
		kDetail:           "detalle",
		kModelOpinion:     "⚠ opinión del modelo",
		kPaths:            "## Rutas de ataque",
		kNoPaths:          "No se identificaron rutas de ataque.",
		kPath:             "Ruta",
		kStates:           "Estados",
		kTechnique:        "técnica",
		kFinding:          "hallazgo",
		kCoverage:         "## Cobertura ATT&CK",
		kNoCoverage:       "La cobertura ATT&CK no se calculó para este escaneo.",
		kTacticCol:        "Táctica",
		kNameCol:          "Nombre",
		kReviewedCol:      "Revisada",
		kYes:              "sí",
		kNo:               "no",
		kNotAssessed:      "## No evaluado",
		kComponentCol:     "Componente",
		kAgentCol:         "Agente",
		kReasonCol:        "Motivo",
		kNoGaps:           "Todos los componentes fueron evaluados.",
		kDiscarded:        "## Descartados por el verificador",
		kDiscardedNote:    "El verificador no encontró respaldo para estos hallazgos; no cuentan como riesgo activo.",
		kNoDiscarded:      "El verificador no descartó ningún hallazgo.",
		kSevCritical:      "Crítica",
		kSevHigh:          "Alta",
		kSevMedium:        "Media",
		kSevLow:           "Baja",
		kSevNone:          "Ninguna",
		kSevUnknown:       "Desconocida",
		kStatusCandidate:  "candidato",
		kStatusSupported:  "respaldado",
		kStatusUnsupport:  "no respaldado",
		kStatusCandidates: "Candidatos",
		kStatusSupporteds: "Respaldados",
		kStatusUnsupports: "No respaldados",
		kLanguage:         "Idioma",
		kLanguageName:     "Español",
		kRisk:             "Riesgo global",
		kRiskNote:         "Severidad más alta entre los hallazgos activos (no incluye los descartados).",
		kContents:         "Contenido",
		kFrameworkCol:     "Marco",
		kKindCol:          "Tipo",
		kStepCol:          "Paso",
		kStatesCol:        "Transición",
		kReviewed:         "Revisada",
		kNotReviewed:      "No revisada",
		kCoverageNote:     "Tácticas Enterprise en orden de la matriz; una táctica no revisada no implica ausencia de riesgo.",
		kGeneratedBy:      "Generado por PiM a partir del escaneo",
		kAttackLinkFor:    "Ver en MITRE ATT&CK:",
		kReportKicker:     "Informe técnico de vulnerabilidades",
		kAssessment:       "Evaluación de dependencias:",
		kAssessedAt:       "Fecha de evaluación",
		kSummaryTotals:    "PiM registró **%d** hallazgos potenciales (activos: %d; descartados por el verificador: %d). Constan en el catálogo CISA KEV de vulnerabilidades explotadas activamente: **%d**.",
		kKEVCol:           "Explotadas (KEV)",
		kOverview:         "Hallazgos por prioridad",
		kPackageCol:       "Paquete",
		kIDCol:            "ID",
		kCVECol:           "CVE",
		kTacticState:      "Estado",
	},
	EN: {
		kTitle:            "# Vulnerability report",
		kTarget:           "Target",
		kScope:            "Authorized scope",
		kDate:             "Date",
		kDisclaimer:       "> **Notice:** the findings in this report are **potential**: they are based on manifests, public advisories and version ranges, and have not been confirmed by exploitation.",
		kSummary:          "## Executive summary",
		kSeverityCol:      "Severity",
		kCountCol:         "Findings",
		kTotal:            "**Total**",
		kKEVCount:         "Actively exploited (KEV)",
		kFindings:         "## Findings",
		kNoFindings:       "No known vulnerabilities were found **in what was assessed**. See the \"Not assessed\" section for components that could not be analyzed.",
		kAliases:          "Aliases",
		kFindingSummary:   "Summary",
		kSeverity:         "Severity",
		kPriority:         "Priority",
		kCVSS:             "CVSS",
		kEPSS:             "EPSS",
		kKEV:              "KEV",
		kKEVYes:           "yes, actively exploited",
		kKEVNo:            "not listed",
		kStatus:           "Status",
		kTechniques:       "Techniques",
		kEvidence:         "Evidence",
		kSource:           "source",
		kDetail:           "detail",
		kModelOpinion:     "⚠ model opinion",
		kPaths:            "## Attack paths",
		kNoPaths:          "No attack paths were identified.",
		kPath:             "Path",
		kStates:           "States",
		kTechnique:        "technique",
		kFinding:          "finding",
		kCoverage:         "## ATT&CK coverage",
		kNoCoverage:       "ATT&CK coverage was not computed for this scan.",
		kTacticCol:        "Tactic",
		kNameCol:          "Name",
		kReviewedCol:      "Reviewed",
		kYes:              "yes",
		kNo:               "no",
		kNotAssessed:      "## Not assessed",
		kComponentCol:     "Component",
		kAgentCol:         "Agent",
		kReasonCol:        "Reason",
		kNoGaps:           "All components were assessed.",
		kDiscarded:        "## Discarded by the verifier",
		kDiscardedNote:    "The verifier found no support for these findings; they do not count as active risk.",
		kNoDiscarded:      "The verifier did not discard any finding.",
		kSevCritical:      "Critical",
		kSevHigh:          "High",
		kSevMedium:        "Medium",
		kSevLow:           "Low",
		kSevNone:          "None",
		kSevUnknown:       "Unknown",
		kStatusCandidate:  "candidate",
		kStatusSupported:  "supported",
		kStatusUnsupport:  "unsupported",
		kStatusCandidates: "Candidates",
		kStatusSupporteds: "Supported",
		kStatusUnsupports: "Unsupported",
		kLanguage:         "Language",
		kLanguageName:     "English",
		kRisk:             "Overall risk",
		kRiskNote:         "Highest severity among active findings (discarded ones are excluded).",
		kContents:         "Contents",
		kFrameworkCol:     "Framework",
		kKindCol:          "Kind",
		kStepCol:          "Step",
		kStatesCol:        "Transition",
		kReviewed:         "Reviewed",
		kNotReviewed:      "Not reviewed",
		kCoverageNote:     "Enterprise tactics in matrix order; an unreviewed tactic does not mean there is no risk.",
		kGeneratedBy:      "Generated by PiM from scan",
		kAttackLinkFor:    "View on MITRE ATT&CK:",
		kReportKicker:     "Technical vulnerability report",
		kAssessment:       "Dependency assessment:",
		kAssessedAt:       "Assessment date",
		kSummaryTotals:    "PiM recorded **%d** potential findings (active: %d; discarded by the verifier: %d). Listed in the CISA KEV catalog of actively exploited vulnerabilities: **%d**.",
		kKEVCol:           "Exploited (KEV)",
		kOverview:         "Findings by priority",
		kPackageCol:       "Package",
		kIDCol:            "ID",
		kCVECol:           "CVE",
		kTacticState:      "Status",
	},
}

var severityKeys = map[findings.Severity]string{
	findings.Critical: kSevCritical,
	findings.High:     kSevHigh,
	findings.Medium:   kSevMedium,
	findings.Low:      kSevLow,
	findings.None:     kSevNone,
	findings.Unknown:  kSevUnknown,
}

var statusKeys = map[findings.Status]string{
	findings.Candidate:   kStatusCandidate,
	findings.Supported:   kStatusSupported,
	findings.Unsupported: kStatusUnsupport,
}

// catalog resolves lang to its texts; the empty Lang means Spanish.
func catalog(lang Lang) (map[string]string, error) {
	if lang == "" {
		lang = ES
	}
	c, ok := catalogs[lang]
	if !ok {
		return nil, fmt.Errorf("unsupported language %q", lang)
	}
	return c, nil
}
