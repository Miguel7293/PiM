package reporter

import (
	"maps"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
)

// Catalog keys of the validation texts. The result or reason code completes the
// prefixes.
const (
	kValidation             = "validation"
	kValidationTitle        = "validation_title"
	kValidationNone         = "validation_none"
	kValidationNote         = "validation_note"
	kValidationNoReason     = "validation_no_reason"
	kValidationReasonOther  = "validation_unlisted_reason"
	kValidationReasonCode   = "validation_code"
	kValidationAt           = "validation_at"
	kValidationAuthorizedBy = "validation_authorized_by"
	kValidationCheck        = "validation_check"
	kValidationImage        = "validation_image"
	kValidationDetail       = "validation_detail"
	kValidationScope        = "validation_scope"
	kDisclaimerChecked      = "disclaimer_checked"

	validationStatePrefix  = "validation_state_"
	validationHelpPrefix   = "validation_help_"
	validationReasonPrefix = "validation_reason_"
)

var validationCatalogs = map[Lang]map[string]string{
	ES: {
		"validation":                                  "Comprobación",
		"validation_title":                            "Comprobaciones en una copia de la aplicación",
		"validation_none":                             "Sin comprobar",
		"validation_note":                             "Cada resultado solo vale para la imagen y las condiciones probadas. No cambia la prioridad ni el estado del hallazgo.",
		"disclaimer_checked":                          "> **Aviso:** los hallazgos de este informe son **potenciales**: se basan en manifiestos, avisos públicos y rangos de versiones. Solo se probaron, en una copia de la aplicación, los que incluyen el resultado de una comprobación.",
		"validation_state_confirmed":                  "Confirmado en una copia de la aplicación",
		"validation_state_inconclusive":               "No concluyente",
		"validation_state_refuted":                    "No ocurrió en las condiciones probadas (no significa que sea seguro)",
		"validation_help_confirmed":                   "El efecto esperado de la vulnerabilidad se vio en la copia.",
		"validation_help_refuted":                     "El efecto esperado no apareció en la copia; con otra imagen, ruta o comprobación podría aparecer.",
		"validation_no_reason":                        "No consta el motivo.",
		"validation_unlisted_reason":                  "El motivo no tiene una descripción en esta versión de PiM.",
		"validation_code":                             "Código del motivo",
		"validation_at":                               "Fecha",
		"validation_authorized_by":                    "Autorizado por",
		"validation_check":                            "Prueba usada",
		"validation_image":                            "Imagen",
		"validation_detail":                           "Detalle",
		"validation_scope":                            "Solo vale para esa imagen y esas condiciones.",
		"validation_reason_invalid_entry":             "La comprobación del catálogo no es válida, así que no se pudo decidir nada.",
		"validation_reason_invalid_marker":            "El texto de prueba que PiM debía buscar en las respuestas no era válido.",
		"validation_reason_control_missing":           "La copia no respondió por completo a la petición de control, la que muestra cómo responde sin el efecto.",
		"validation_reason_control_unexpected_status": "La petición de control recibió un código HTTP que no era el esperado.",
		"validation_reason_control_unexpected_marker": "La respuesta de control no fue la esperada respecto al texto de prueba, así que no sirve para comparar.",
		"validation_reason_check_missing":             "La copia no respondió por completo a la petición de comprobación.",
		"validation_reason_check_unexpected_status":   "La petición de comprobación recibió un código HTTP que no era el esperado.",
		"validation_reason_check_repeats_control":     "La respuesta a la comprobación repite el texto de prueba del control y no trae el suyo, como haría una caché, así que no dice nada de la comprobación.",
		"validation_reason_reach_not_proven":          "El efecto no apareció, pero no se pudo demostrar que la petición llegara al código del paquete.",
		"validation_reason_version_unreadable":        "No se pudo leer en la imagen la versión instalada del paquete. No se ejecutó nada.",
		"validation_reason_version_mismatch":          "La imagen no tiene la versión del paquete que indica el hallazgo. No se ejecutó nada.",
		"validation_reason_version_not_reviewed":      "La comprobación no está revisada para la versión del paquete que tiene la imagen. No se ejecutó nada.",
		"validation_reason_copy_not_running":          "La copia de la aplicación no arrancó, o se cerró antes de responder.",
		"validation_reason_copy_out_of_memory":        "La copia de la aplicación se cerró porque agotó su memoria.",
		"validation_reason_copy_not_ready":            "La copia de la aplicación arrancó, pero no aceptó conexiones a tiempo.",
		"validation_reason_client_failed":             "Falló el programa que envía las peticiones a la copia.",
		"validation_reason_client_report_invalid":     "El programa que envía las peticiones devolvió un resultado que no se pudo interpretar.",
		"validation_reason_time_limit":                "Se agotó el tiempo de la comprobación.",
	},
	EN: {
		"validation":                                  "Check",
		"validation_title":                            "Checks on a copy of the application",
		"validation_none":                             "Not checked",
		"validation_note":                             "Each result only applies to the tested image and conditions. It does not change the priority or status of the finding.",
		"disclaimer_checked":                          "> **Notice:** the findings in this report are **potential**: they are based on manifests, public advisories and version ranges. Only those that include the result of a check were tried, on a copy of the application.",
		"validation_state_confirmed":                  "Confirmed on a copy of the application",
		"validation_state_inconclusive":               "Inconclusive",
		"validation_state_refuted":                    "Did not happen under the tested conditions (this does not mean it is safe)",
		"validation_help_confirmed":                   "The expected effect of the vulnerability was seen on the copy.",
		"validation_help_refuted":                     "The expected effect did not appear on the copy; it could with another image, route or check.",
		"validation_no_reason":                        "No reason was recorded.",
		"validation_unlisted_reason":                  "This version of PiM has no description for the reason.",
		"validation_code":                             "Reason code",
		"validation_at":                               "Date",
		"validation_authorized_by":                    "Authorized by",
		"validation_check":                            "Check used",
		"validation_image":                            "Image",
		"validation_detail":                           "Detail",
		"validation_scope":                            "It only applies to that image and those conditions.",
		"validation_reason_invalid_entry":             "The check in the catalog is not valid, so nothing could be decided.",
		"validation_reason_invalid_marker":            "The test text that PiM had to look for in the responses was not valid.",
		"validation_reason_control_missing":           "The copy did not fully answer the control request, the one that shows how it responds without the effect.",
		"validation_reason_control_unexpected_status": "The control request received an HTTP code that was not the expected one.",
		"validation_reason_control_unexpected_marker": "The control response was not as expected regarding the test text, so it cannot be used to compare.",
		"validation_reason_check_missing":             "The copy did not fully answer the check request.",
		"validation_reason_check_unexpected_status":   "The check request received an HTTP code that was not the expected one.",
		"validation_reason_check_repeats_control":     "The response to the check repeats the test text of the control and does not have its own, as a cache would do, so it says nothing about the check.",
		"validation_reason_reach_not_proven":          "The effect did not appear, but it could not be shown that the request reached the code of the package.",
		"validation_reason_version_unreadable":        "The installed version of the package could not be read in the image. Nothing was run.",
		"validation_reason_version_mismatch":          "The image does not have the package version of the finding. Nothing was run.",
		"validation_reason_version_not_reviewed":      "The check has not been reviewed for the package version in the image. Nothing was run.",
		"validation_reason_copy_not_running":          "The copy of the application did not start, or ended before answering.",
		"validation_reason_copy_out_of_memory":        "The copy of the application ended because it used up its memory.",
		"validation_reason_copy_not_ready":            "The copy of the application started, but did not accept connections in time.",
		"validation_reason_client_failed":             "The program that sends the requests to the copy failed.",
		"validation_reason_client_report_invalid":     "The program that sends the requests returned a result that could not be interpreted.",
		"validation_reason_time_limit":                "The time for the check ran out.",
	},
}

func init() {
	for lang, texts := range validationCatalogs {
		maps.Copy(catalogs[lang], texts)
	}
}

// validationOrder goes from what was proven to what did not happen. Inconclusive
// is apart from Refuted: it proves nothing.
var validationOrder = []findings.ValidationResult{findings.Confirmed, findings.Inconclusive, findings.Refuted}

// validationFact is one line about a check. Its value comes from the stored
// result and each format must escape it.
type validationFact struct{ Label, Value string }

// validationText is a validation ready to write. State and Note are texts of
// the catalog.
type validationText struct {
	State, Note string
	Facts       []validationFact
}

func newValidationText(texts map[string]string, v *findings.Validation) *validationText {
	if v == nil {
		return nil
	}
	note, code := validationNote(texts, *v)
	t := &validationText{State: validationLabel(texts, v.Result), Note: note + " " + texts[kValidationScope]}
	at := ""
	if v.At != nil {
		at = v.At.UTC().Format(dateLayout)
	}
	for _, f := range []validationFact{
		{texts[kValidationReasonCode], code},
		{texts[kValidationAt], at},
		{texts[kValidationAuthorizedBy], v.AuthorizedBy},
		{texts[kValidationCheck], v.Check},
		{texts[kValidationImage], v.ImageDigest},
		{texts[kValidationDetail], v.Detail},
	} {
		if f.Value != "" {
			t.Facts = append(t.Facts, f)
		}
	}
	return t
}

func validationLabel(texts map[string]string, r findings.ValidationResult) string {
	if label, ok := texts[validationStatePrefix+string(r)]; ok {
		return label
	}
	return texts[validationStatePrefix+string(findings.Inconclusive)]
}

// validationNote explains the result. code is the reason only when it has no
// text, because it comes from a newer version.
func validationNote(texts map[string]string, v findings.Validation) (note, code string) {
	var parts []string
	if help := texts[validationHelpPrefix+string(v.Result)]; help != "" {
		parts = append(parts, help)
	}
	if reason, ok := texts[validationReasonPrefix+v.Reason]; ok {
		parts = append(parts, reason)
	} else if v.Reason != "" {
		parts, code = append(parts, texts[kValidationReasonOther]), v.Reason
	} else if len(parts) == 0 {
		parts = append(parts, texts[kValidationNoReason])
	}
	return strings.Join(parts, " "), code
}

// countValidations counts the findings by result, or returns nil if none has one.
func countValidations(texts map[string]string, all []findings.Finding) []usageCount {
	byLabel := make(map[string]int)
	without := 0
	for _, f := range all {
		if f.Validation == nil {
			without++
		} else {
			byLabel[validationLabel(texts, f.Validation.Result)]++
		}
	}
	if without == len(all) {
		return nil
	}
	var out []usageCount
	for _, r := range validationOrder {
		label := validationLabel(texts, r)
		out = append(out, usageCount{label, byLabel[label]})
	}
	if without > 0 {
		out = append(out, usageCount{texts[kValidationNone], without})
	}
	return out
}

// disclaimer does not say that nothing was tried when something was.
func disclaimer(texts map[string]string, all []findings.Finding) string {
	for _, f := range all {
		if f.Validation != nil {
			return texts[kDisclaimerChecked]
		}
	}
	return texts[kDisclaimer]
}

func (m *markdown) validation(v *findings.Validation) {
	t := newValidationText(m.texts, v)
	if t == nil {
		return
	}
	m.line("- **%s:** %s. %s", m.t(kValidation), t.State, t.Note)
	for _, f := range t.Facts {
		m.line("  - %s: %s", f.Label, escape(f.Value))
	}
}

func (m *markdown) validationSummary(all []findings.Finding) {
	counts := countValidations(m.texts, all)
	if counts == nil {
		return
	}
	m.line("### %s", m.t(kValidationTitle))
	m.line("")
	m.line("| %s | %s |", m.t(kValidation), m.t(kCountCol))
	m.line("| --- | ---: |")
	for _, c := range counts {
		m.line("| %s | %d |", c.Label, c.Count)
	}
	m.line("")
	m.line("%s", m.t(kValidationNote))
	m.line("")
}
