package checks

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/Miguel7293/PiM/internal/findings"
)

// Reasons of an inconclusive result. They are stable codes.
const (
	ReasonInvalidEntry            = "invalid_entry"
	ReasonInvalidMarker           = "invalid_marker"
	ReasonControlMissing          = "control_missing"
	ReasonControlUnexpectedStatus = "control_unexpected_status"
	ReasonControlUnexpectedMarker = "control_unexpected_marker"
	ReasonCheckMissing            = "check_missing"
	ReasonCheckUnexpectedStatus   = "check_unexpected_status"
	ReasonReachNotProven          = "reach_not_proven"
)

// Response is all that is kept of a response: never its body or headers.
//
// A response that was cut or not read whole must be treated as missing (nil),
// because a marker that was not seen could be in the rest.
type Response struct {
	Status int
	Marker bool
}

// Summarize reduces a complete response to what Decide needs. A malformed
// marker is never found; Decide rejects it.
func Summarize(status int, body []byte, marker string) Response {
	return Response{Status: status, Marker: markerPattern.MatchString(marker) && bytes.Contains(body, []byte(marker))}
}

// Decide judges a check from the summaries of its two responses; nil means that
// there was none. Each one must have been summarized with its own marker. It is a pure function. Every doubt is inconclusive, and a
// refuted result says only that the effect did not happen in this copy.
//
// The caller adds the image, who authorized the check and the time.
func Decide(e Entry, markers Markers, control, check *Response) findings.Validation {
	v := findings.Validation{Detail: "control: " + control.describe() + "; check: " + check.describe()}
	if validID(e.ID) {
		v.Check = e.ID
	}
	v.Result, v.Reason = decide(e, markers, control, check)
	return v
}

func decide(e Entry, markers Markers, control, check *Response) (findings.ValidationResult, string) {
	reason := ""
	switch {
	case e.validate() != nil:
		reason = ReasonInvalidEntry
	case markers.Validate() != nil:
		reason = ReasonInvalidMarker
	case control == nil:
		reason = ReasonControlMissing
	case !e.Control.Expect.status(control):
		reason = ReasonControlUnexpectedStatus
	case !e.Control.Expect.marker(control):
		reason = ReasonControlUnexpectedMarker
	case check == nil:
		reason = ReasonCheckMissing
	// Even with the marker: a response that nobody foresaw proves nothing.
	case !e.Check.Expect.status(check):
		reason = ReasonCheckUnexpectedStatus
	case e.Check.Expect.marker(check):
		return findings.Confirmed, ""
	case !e.ProvesReached:
		reason = ReasonReachNotProven
	default:
		return findings.Refuted, ""
	}
	return findings.Inconclusive, reason
}

func (x Expect) status(r *Response) bool { return slices.Contains(x.Statuses, r.Status) }

func (x Expect) marker(r *Response) bool { return r.Marker == (x.Marker == Present) }

func (r *Response) describe() string {
	if r == nil {
		return "no response"
	}
	presence := Absent
	if r.Marker {
		presence = Present
	}
	return fmt.Sprintf("HTTP %d, marker %s", r.Status, presence)
}
