package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
)

// Verdict is the model's opinion on whether a supported finding is exploitable.
type Verdict string

const (
	Likely       Verdict = "likely"
	Unlikely     Verdict = "unlikely"
	Inconclusive Verdict = "inconclusive"
)

// promptV1 asks the model for a second opinion on a finding that the rules
// already supported. Version 1. It carries only structured data from the
// local mirror and the structure graph: never source code nor client paths.
// Placeholders are filled by buildPrompt in this order: package, version,
// vulnerability ID, aliases, summary, evidence lines.
const promptV1 = `You review a dependency vulnerability finding for a security report.
Use only the data below. Do not mention any vulnerability, weakness or advisory
identifier that does not appear in the data.

Package: %s
Version: %s
Vulnerability ID: %s
Aliases: %s
Advisory summary: %s
Evidence:
%s
Answer with a single JSON object and nothing else, exactly with this schema:
{"verdict":"likely|unlikely|inconclusive","reason":"<one or two sentences>"}
"verdict" is whether the vulnerability is likely to affect this project.
`

const maxReasonLen = 500

// absPath matches Windows drive paths, UNC paths and Unix absolute paths that
// start a token. URLs are not matched: their slashes follow a colon.
var absPath = regexp.MustCompile(`(?i)\b[a-z]:[\\/][^\s,;]*|\\\\[^\s,;]+|(?:^|[\s=("'])(/[^\s,;/][^\s,;]*)`)

// sanitize removes absolute paths and newlines from a value bound for the prompt.
func sanitize(s string) string {
	s = absPath.ReplaceAllStringFunc(s, func(m string) string {
		// Keep the single delimiter that the Unix alternative consumes.
		if m != "" && strings.ContainsRune(" \t\n\r=(\"'", rune(m[0])) {
			return m[:1] + "[path]"
		}
		return "[path]"
	})
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "(none)"
	}
	return s
}

func buildPrompt(f findings.Finding) string {
	var lines strings.Builder
	for _, e := range f.Evidence {
		// Location is deliberately omitted: it may point at client files.
		fmt.Fprintf(&lines, "- %s (%s): %s\n", sanitize(string(e.Kind)), sanitize(e.Source), sanitize(e.Detail))
	}
	if lines.Len() == 0 {
		lines.WriteString("- (none)\n")
	}
	return fmt.Sprintf(promptV1, sanitize(f.Package), sanitize(f.Version), sanitize(f.VulnID),
		sanitize(strings.Join(f.Aliases, ", ")), sanitize(f.Summary), lines.String())
}

// vulnID matches identifiers of the common vulnerability and weakness
// databases (CVE, GHSA, GO, CWE, OSV, PYSEC, RUSTSEC, CAPEC...).
var vulnID = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}|GO-\d{4}-\d+|CWE-\d+|CAPEC-\d+|OSV-[0-9a-z-]*\d|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GSD-\d{4}-\d+|[a-z]+SA-\d{4}-\d+)\b`)

func knownIDs(input string) map[string]bool {
	known := map[string]bool{}
	for _, id := range vulnID.FindAllString(input, -1) {
		known[strings.ToUpper(id)] = true
	}
	return known
}

// unknownIDs returns identifiers in output that the input did not contain.
func unknownIDs(output string, known map[string]bool) []string {
	invented := map[string]bool{}
	for _, id := range vulnID.FindAllString(output, -1) {
		if id = strings.ToUpper(id); !known[id] {
			invented[id] = true
		}
	}
	return sortedKeys(invented)
}

type opinionJSON struct {
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason"`
}

// parseOpinion accepts exactly one JSON object with the two known fields.
func parseOpinion(raw string) (opinionJSON, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(strings.TrimSpace(raw))))
	dec.DisallowUnknownFields()
	var op opinionJSON
	if err := dec.Decode(&op); err != nil {
		return op, fmt.Errorf("decode opinion: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return op, errors.New("decode opinion: trailing data")
	}
	switch op.Verdict {
	case Likely, Unlikely, Inconclusive:
	default:
		return op, fmt.Errorf("decode opinion: invalid verdict %q", op.Verdict)
	}
	op.Reason = strings.Join(strings.Fields(op.Reason), " ")
	if op.Reason == "" {
		return op, errors.New("decode opinion: empty reason")
	}
	if len(op.Reason) > maxReasonLen {
		return op, errors.New("decode opinion: reason too long")
	}
	return op, nil
}
