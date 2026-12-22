package reporter

import (
	"fmt"
	"maps"
	"strings"

	"github.com/Miguel7293/PiM/internal/agents/verifier"
	"github.com/Miguel7293/PiM/internal/findings"
)

// Catalog keys of the usage texts. The state or reason code completes the
// prefixes, so a new code of the reach agent only needs its texts.
const (
	kUsageTitle       = "usage_title"
	kUsage            = "usage"
	kUsageFunction    = "usage_function"
	kUsageFunctions   = "usage_functions"
	kUsageVia         = "usage_via"
	kUsageLocations   = "usage_locations"
	kUsageMore        = "usage_more"
	kUsageNote        = "usage_note"
	kUsageNotAnalyzed = "usage_not_analyzed"
	kUsageReasonOther = "usage_unlisted_reason"
	kReachability     = "evidence_reachability"
	kDevOnly          = "evidence_dev_only"

	usageStatePrefix  = "usage_state_"
	usageHelpPrefix   = "usage_help_"
	usageReasonPrefix = "usage_reason_"
)

var usageCatalogs = map[Lang]map[string]string{
	ES: {
		"usage_title":                         "Uso en el código del proyecto",
		"usage":                               "Uso en el código",
		"usage_function":                      "Función vulnerable",
		"usage_functions":                     "Funciones vulnerables",
		"usage_via":                           "Llega por",
		"usage_locations":                     "Ubicaciones",
		"usage_more":                          "y %d más",
		"usage_note":                          "Dato informativo: no cambia la prioridad ni confirma que el proyecto sea vulnerable o seguro.",
		"usage_not_analyzed":                  "Sin este análisis (solo se hace para npm)",
		"usage_state_function_used":           "Usa la función vulnerable",
		"usage_state_package_used":            "Usa el paquete",
		"usage_state_via_dependency":          "Llega por otra dependencia",
		"usage_state_not_found":               "No se vio uso (no significa que sea seguro)",
		"usage_state_unknown":                 "No se pudo saber",
		"usage_help_function_used":            "El código usa una función que el aviso señala como vulnerable.",
		"usage_help_package_used":             "El código importa el paquete; PiM no tiene registradas las funciones vulnerables de este aviso.",
		"usage_help_via_dependency":           "El código usa una dependencia que trae este paquete.",
		"usage_help_not_found":                "Se leyó el código y nada importa el paquete ni una dependencia que lo traiga.",
		"usage_help_unknown":                  "No consta el motivo.",
		"usage_unlisted_reason":               "Motivo: %s.",
		"evidence_reachability":               "presente en producción",
		"evidence_dev_only":                   "solo en desarrollo",
		"usage_reason_source_disabled":        "Se pidió no leer el código del proyecto.",
		"usage_reason_target_unreadable":      "No se pudo abrir la carpeta del proyecto.",
		"usage_reason_no_source_code":         "No hay código JavaScript ni TypeScript, aparte de las pruebas.",
		"usage_reason_version_unresolved":     "No se sabe cuál de las versiones instaladas usa el código.",
		"usage_reason_builtin_name":           "El código importa un módulo de Node.js que se llama igual que el paquete; no se sabe cuál de los dos carga.",
		"usage_reason_undeclared_import":      "El código importa un paquete que trae a este, pero ningún package.json lo declara.",
		"usage_reason_implicit_use":           "Un compilador u otro paquete puede cargarlo sin que el código lo nombre.",
		"usage_reason_name_mentioned":         "Nada importa el paquete, pero su nombre aparece en el código, en un script o en la configuración.",
		"usage_reason_dependency_mentioned":   "Nada importa la dependencia que trae este paquete, pero su nombre aparece en el código, en un script o en la configuración.",
		"usage_reason_scan_incomplete":        "La lectura del código llegó a un límite de tamaño, cantidad o tiempo y quedó incompleta.",
		"usage_reason_code_unreadable":        "No se pudo leer o interpretar algún archivo o carpeta del código.",
		"usage_reason_code_unsupported":       "Hay código en un formato que PiM no analiza.",
		"usage_reason_dynamic_loading":        "El código carga módulos cuyo nombre no se puede saber sin ejecutarlo.",
		"usage_reason_output_folder":          "No se leyó una carpeta que parece resultado de una compilación, y no se pudo confirmar que lo sea.",
		"usage_reason_local_package":          "Una dependencia es una carpeta local que no se leyó.",
		"usage_reason_manifest_unreadable":    "No se pudo leer un package.json.",
		"usage_reason_script_command":         "Un script ejecuta un comando y no se sabe de qué paquete es.",
		"usage_reason_dependencies_unknown":   "El código importa otros paquetes y no se sabe todo lo que cargan: no hay lockfile, o es de un tipo que no lo indica (Yarn, npm 6).",
		"usage_reason_function_not_seen":      "El código usa el paquete, pero no se vio que use una función vulnerable. No significa que sea seguro.",
		"usage_reason_function_not_traceable": "El código usa el paquete de una forma que no se puede seguir; podría llamar a una función vulnerable.",
		"usage_reason_tests_only":             "Solo las pruebas importan el paquete o una dependencia que lo trae.",
		"usage_reason_types_only":             "Solo se importan tipos, que no se ejecutan.",
		"usage_reason_tests_and_types_only":   "Solo lo importan las pruebas, o solo se importan sus tipos.",
	},
	EN: {
		"usage_title":                         "Use in the project's code",
		"usage":                               "Use in the code",
		"usage_function":                      "Vulnerable function",
		"usage_functions":                     "Vulnerable functions",
		"usage_via":                           "Comes through",
		"usage_locations":                     "Locations",
		"usage_more":                          "and %d more",
		"usage_note":                          "For information only: it does not change the priority or confirm that the project is vulnerable or safe.",
		"usage_not_analyzed":                  "Without this analysis (npm only)",
		"usage_state_function_used":           "Uses the vulnerable function",
		"usage_state_package_used":            "Uses the package",
		"usage_state_via_dependency":          "Comes through another dependency",
		"usage_state_not_found":               "No use seen (this does not mean it is safe)",
		"usage_state_unknown":                 "Could not be determined",
		"usage_help_function_used":            "The code uses a function that the advisory reports as vulnerable.",
		"usage_help_package_used":             "The code imports the package; PiM has no record of the vulnerable functions of this advisory.",
		"usage_help_via_dependency":           "The code uses a dependency that brings this package.",
		"usage_help_not_found":                "The code was read and nothing imports the package or a dependency that brings it.",
		"usage_help_unknown":                  "No reason was recorded.",
		"usage_unlisted_reason":               "Reason: %s.",
		"evidence_reachability":               "present in production",
		"evidence_dev_only":                   "development only",
		"usage_reason_source_disabled":        "The scan was asked not to read the code of the project.",
		"usage_reason_target_unreadable":      "The project folder could not be opened.",
		"usage_reason_no_source_code":         "There is no JavaScript or TypeScript code besides tests.",
		"usage_reason_version_unresolved":     "It is not known which of the installed versions the code uses.",
		"usage_reason_builtin_name":           "The code imports a Node.js module with the same name as the package; it is not known which of the two it loads.",
		"usage_reason_undeclared_import":      "The code imports a package that brings this one, but no package.json declares it.",
		"usage_reason_implicit_use":           "A compiler or another package may load it without the code naming it.",
		"usage_reason_name_mentioned":         "Nothing imports the package, but its name appears in the code, a script or the configuration.",
		"usage_reason_dependency_mentioned":   "Nothing imports the dependency that brings this package, but its name appears in the code, a script or the configuration.",
		"usage_reason_scan_incomplete":        "Reading the code reached a limit of size, number or time and is incomplete.",
		"usage_reason_code_unreadable":        "Some file or folder of the code could not be read or parsed.",
		"usage_reason_code_unsupported":       "There is code in a format that PiM does not analyze.",
		"usage_reason_dynamic_loading":        "The code loads modules whose name cannot be known without running it.",
		"usage_reason_output_folder":          "A folder that looks like build output was not read, and that could not be confirmed.",
		"usage_reason_local_package":          "A dependency is a local folder that was not read.",
		"usage_reason_manifest_unreadable":    "A package.json could not be read.",
		"usage_reason_script_command":         "A script runs a command and it is not known which package it belongs to.",
		"usage_reason_dependencies_unknown":   "The code imports other packages and it is not known all that they load: there is no lockfile, or it is of a kind that does not say it (Yarn, npm 6).",
		"usage_reason_function_not_seen":      "The code uses the package, but no use of a vulnerable function was seen. This does not mean it is safe.",
		"usage_reason_function_not_traceable": "The code uses the package in a way that cannot be followed; it may call a vulnerable function.",
		"usage_reason_tests_only":             "Only tests import the package or a dependency that brings it.",
		"usage_reason_types_only":             "Only types are imported, and they do not run.",
		"usage_reason_tests_and_types_only":   "Only tests import it, or only its types are imported.",
	},
}

func init() {
	for lang, texts := range usageCatalogs {
		maps.Copy(catalogs[lang], texts)
	}
}

// usageOrder lists the states from the clearest use to none. An unknown use
// goes before NotFound: it may still be one.
var usageOrder = []findings.UsageState{
	findings.FunctionUsed, findings.PackageUsed, findings.ViaDependency, findings.UsageUnknown, findings.NotFound,
}

// usageText is the usage of a finding ready to write. State, Note,
// FunctionLabel and More are texts of the catalog; Function, Via and the
// files of Locations come from the project and each format must escape them.
type usageText struct {
	State, Note             string
	FunctionLabel, Function string
	Via                     string
	Locations               []findings.UsageLocation
	More                    string
}

// newUsageText returns nil for a finding without usage: another ecosystem, or
// a scan that predates it.
func newUsageText(texts map[string]string, u *findings.Usage) *usageText {
	if u == nil {
		return nil
	}
	t := &usageText{State: usageLabel(texts, u.State), Note: usageNote(texts, *u), Function: u.Function,
		FunctionLabel: texts[kUsageFunctions], Via: u.Via, Locations: u.Locations}
	if u.State == findings.FunctionUsed {
		t.FunctionLabel = texts[kUsageFunction]
	}
	if more := u.LocationsTotal - len(u.Locations); more > 0 {
		t.More = fmt.Sprintf(texts[kUsageMore], more)
	}
	return t
}

func usageLabel(texts map[string]string, s findings.UsageState) string {
	if label, ok := texts[usageStatePrefix+string(s)]; ok {
		return label
	}
	return texts[usageStatePrefix+string(findings.UsageUnknown)]
}

// usageNote explains the state in one sentence. A reason without a text, from
// a newer version, is shown as its code, which has no special characters.
func usageNote(texts map[string]string, u findings.Usage) string {
	if u.Reason == "" {
		return texts[usageHelpPrefix+string(u.State)]
	}
	if note, ok := texts[usageReasonPrefix+u.Reason]; ok {
		return note
	}
	return fmt.Sprintf(texts[kUsageReasonOther], strings.ReplaceAll(u.Reason, "_", " "))
}

type usageCount struct {
	Label string
	Count int
}

// countUsage counts the findings by usage, or returns nil if none has it.
func countUsage(texts map[string]string, all []findings.Finding) []usageCount {
	byState := make(map[findings.UsageState]int)
	without := 0
	for _, f := range all {
		if f.Usage == nil {
			without++
		} else {
			byState[f.Usage.State]++
		}
	}
	if without == len(all) {
		return nil
	}
	var out []usageCount
	for _, s := range usageOrder {
		out = append(out, usageCount{usageLabel(texts, s), byState[s]})
	}
	if without > 0 {
		out = append(out, usageCount{texts[kUsageNotAnalyzed], without})
	}
	return out
}

// evidenceKind names a kind of evidence. "reachability" only says that the
// package is installed in production, which is easy to take for the usage.
func evidenceKind(texts map[string]string, e findings.Evidence) string {
	switch {
	case e.Kind != findings.Reachability:
		return string(e.Kind)
	case strings.HasPrefix(e.Detail, verifier.ReasonDevOnly):
		return texts[kDevOnly]
	}
	return texts[kReachability]
}

func (m *markdown) usage(u *findings.Usage) {
	t := newUsageText(m.texts, u)
	if t == nil {
		return
	}
	m.line("- **%s:** %s. %s", m.t(kUsage), t.State, t.Note)
	// The label before each value keeps a path such as "- x" or "~~~" from
	// starting a block of its own.
	if t.Function != "" {
		m.line("  - %s: %s", t.FunctionLabel, escape(t.Function))
	}
	if t.Via != "" {
		m.line("  - %s: %s", m.t(kUsageVia), escape(t.Via))
	}
	if len(t.Locations) == 0 {
		return
	}
	places := make([]string, len(t.Locations))
	for i, l := range t.Locations {
		places[i] = fmt.Sprintf("%s:%d", escape(l.File), l.Line)
	}
	list := strings.Join(places, ", ")
	if t.More != "" {
		list += " " + t.More
	}
	m.line("  - %s: %s", m.t(kUsageLocations), list)
}

func (m *markdown) usageSummary(all []findings.Finding) {
	counts := countUsage(m.texts, all)
	if counts == nil {
		return
	}
	m.line("### %s", m.t(kUsageTitle))
	m.line("")
	m.line("| %s | %s |", m.t(kUsage), m.t(kCountCol))
	m.line("| --- | ---: |")
	for _, c := range counts {
		m.line("| %s | %d |", c.Label, c.Count)
	}
	m.line("")
	m.line("%s", m.t(kUsageNote))
	m.line("")
}
