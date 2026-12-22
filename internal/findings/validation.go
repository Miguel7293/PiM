package findings

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// ValidationResult says what happened when a finding was tried on a disposable
// copy of the application.
type ValidationResult string

const (
	// Confirmed means the expected effect was seen in the copy.
	Confirmed ValidationResult = "confirmed"
	// Refuted means only that the effect did not happen under the tested
	// conditions. It does not mean "safe": another image, route or check may
	// still trigger the vulnerability.
	Refuted ValidationResult = "refuted"
	// Inconclusive means the check proved nothing; Reason says why.
	Inconclusive ValidationResult = "inconclusive"
)

// MaxValidationDetail is the longest Detail accepted, in bytes.
const MaxValidationDetail = 200

// Validation records the outcome of checking a finding on a copy of the
// application. It is informative: it changes neither a finding's status nor its
// priority, and a Refuted result does not mean that the project is safe.
type Validation struct {
	Result ValidationResult `json:"result"`
	// Reason is a short stable code such as "route_unreachable", never a sentence.
	Reason string `json:"reason,omitempty"`
	// Check identifies the catalog check, in lower case.
	Check string `json:"check,omitempty"`
	// ImageDigest is the "sha256:..." digest of the tested image.
	ImageDigest  string     `json:"image_digest,omitempty"`
	AuthorizedBy string     `json:"authorized_by,omitempty"`
	At           *time.Time `json:"at,omitempty"`
	// Detail holds HTTP codes and whether the marker appeared. It never carries
	// response bodies, headers or fragments of them.
	Detail string `json:"detail,omitempty"`
}

var (
	validationCode = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	imageDigest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Validate checks the result and the format of the fields that are present.
// Errors do not quote free text.
func (v Validation) Validate() error {
	switch v.Result {
	case Confirmed, Refuted:
	case Inconclusive:
		if v.Reason == "" {
			return fmt.Errorf("validation: %s requires a reason", v.Result)
		}
	default:
		return fmt.Errorf("validation: invalid result %q", v.Result)
	}
	if v.Reason != "" && !validationCode.MatchString(v.Reason) {
		return fmt.Errorf("validation: reason must be a short lower case code")
	}
	if v.Check != "" && !validationCode.MatchString(v.Check) {
		return fmt.Errorf("validation: check must be a short lower case code")
	}
	if v.ImageDigest != "" && !imageDigest.MatchString(v.ImageDigest) {
		return fmt.Errorf("validation: image digest must be sha256: and 64 hexadecimal digits")
	}
	// A long or multi-line detail is a sign of a pasted response.
	if len(v.Detail) > MaxValidationDetail || strings.ContainsFunc(v.Detail, unicode.IsControl) {
		return fmt.Errorf("validation: detail must be one line of at most %d bytes", MaxValidationDetail)
	}
	return nil
}

func cloneValidation(v *Validation) *Validation {
	if v == nil {
		return nil
	}
	c := *v
	if v.At != nil {
		at := *v.At
		c.At = &at
	}
	return &c
}

// validationRank orders results by what must not be hidden. Inconclusive
// outranks Refuted so that a doubt is never reported as a clean result.
var validationRank = map[ValidationResult]int{Confirmed: 3, Inconclusive: 2, Refuted: 1}

// mergeValidation picks one of two validations whole, since mixing the fields
// of two runs would describe a run that never happened. The higher rank wins,
// then the later date, then JSON order, so the result does not depend on which
// one came first.
func mergeValidation(a, b *Validation) *Validation {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case validationRank[a.Result] != validationRank[b.Result]:
		if validationRank[a.Result] > validationRank[b.Result] {
			return a
		}
		return b
	}
	var atA, atB time.Time
	if a.At != nil {
		atA = *a.At
	}
	if b.At != nil {
		atB = *b.At
	}
	if n := atA.Compare(atB); n > 0 {
		return a
	} else if n < 0 {
		return b
	}
	dataA, _ := json.Marshal(a)
	dataB, _ := json.Marshal(b)
	if string(dataA) <= string(dataB) {
		return a
	}
	return b
}
