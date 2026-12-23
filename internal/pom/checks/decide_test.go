package checks

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
)

const testMarker = "pim0123456789abcdef0123456789abcdef"

var testMarkers = Markers{Control: "pim" + strings.Repeat("0", 32), Check: testMarker}

func TestDecide(t *testing.T) {
	proven := example(t)
	unproven := example(t)
	unproven.ProvesReached = false
	// The control does not show the marker and the check does.
	silent := example(t)
	silent.ProvesReached, silent.Control.Expect.Marker = false, Absent
	// The effect is that the marker disappears.
	removed := example(t)
	removed.Check.Expect.Marker = Absent
	invalid := example(t)
	invalid.ReviewedBy = ""

	// control has its own marker, and the others are responses to the check.
	control := &Response{200, true, true}
	with, without := &Response{200, true, false}, &Response{200, false, false}
	repeated, both := &Response{200, false, true}, &Response{200, true, true}
	tests := []struct {
		name           string
		entry          Entry
		markers        Markers
		control, check *Response
		result         findings.ValidationResult
		reason         string
	}{
		{"effect", proven, testMarkers, control, with, findings.Confirmed, ""},
		{"effect without proof of reach", unproven, testMarkers, control, with, findings.Confirmed, ""},
		{"effect only in the check", silent, testMarkers, without, with, findings.Confirmed, ""},
		{"effect by absence", removed, testMarkers, control, without, findings.Confirmed, ""},
		{"no effect", proven, testMarkers, control, without, findings.Refuted, ""},
		{"no effect by absence", removed, testMarkers, control, with, findings.Refuted, ""},
		{"no effect without proof of reach", unproven, testMarkers, control, without, findings.Inconclusive, ReasonReachNotProven},
		{"no effect with a silent control", silent, testMarkers, without, without, findings.Inconclusive, ReasonReachNotProven},

		{"control repeated", proven, testMarkers, control, repeated, findings.Inconclusive, ReasonCheckRepeatsControl},
		{"control repeated when absence is the effect", removed, testMarkers, control, repeated, findings.Inconclusive, ReasonCheckRepeatsControl},
		{"control repeated without proof of reach", unproven, testMarkers, control, repeated, findings.Inconclusive, ReasonCheckRepeatsControl},
		{"control repeated after a silent control", silent, testMarkers, without, repeated, findings.Inconclusive, ReasonCheckRepeatsControl},
		{"control repeated with another status", proven, testMarkers, control, &Response{500, false, true}, findings.Inconclusive, ReasonCheckUnexpectedStatus},
		{"control repeated after a wrong control", proven, testMarkers, without, repeated, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"both markers", proven, testMarkers, control, both, findings.Confirmed, ""},
		{"both markers when absence is the effect", removed, testMarkers, control, both, findings.Refuted, ""},
		{"control that contradicts itself", proven, testMarkers, with, with, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"silent control that contradicts itself", silent, testMarkers, repeated, with, findings.Inconclusive, ReasonControlUnexpectedMarker},

		{"no responses", proven, testMarkers, nil, nil, findings.Inconclusive, ReasonControlMissing},
		{"no control", proven, testMarkers, nil, with, findings.Inconclusive, ReasonControlMissing},
		{"no check", proven, testMarkers, control, nil, findings.Inconclusive, ReasonCheckMissing},
		{"empty control", proven, testMarkers, &Response{}, without, findings.Inconclusive, ReasonControlUnexpectedStatus},
		{"empty check", proven, testMarkers, control, &Response{}, findings.Inconclusive, ReasonCheckUnexpectedStatus},
		{"control status", proven, testMarkers, &Response{404, true, true}, with, findings.Inconclusive, ReasonControlUnexpectedStatus},
		{"control without the marker", proven, testMarkers, without, with, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"control with a marker nobody expected", silent, testMarkers, control, with, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"check status", proven, testMarkers, control, &Response{500, false, false}, findings.Inconclusive, ReasonCheckUnexpectedStatus},
		{"check status with the marker", proven, testMarkers, control, &Response{500, true, false}, findings.Inconclusive, ReasonCheckUnexpectedStatus},

		{"no markers", proven, Markers{}, control, without, findings.Inconclusive, ReasonInvalidMarker},
		{"no control marker", proven, Markers{Check: testMarker}, control, with, findings.Inconclusive, ReasonInvalidMarker},
		{"no check marker", proven, Markers{Control: testMarker}, control, with, findings.Inconclusive, ReasonInvalidMarker},
		{"same marker", proven, Markers{testMarker, testMarker}, control, with, findings.Inconclusive, ReasonInvalidMarker},
		{"malformed marker", proven, Markers{"marker", testMarker}, control, with, findings.Inconclusive, ReasonInvalidMarker},
		{"entry that was not loaded", Entry{}, testMarkers, control, without, findings.Inconclusive, ReasonInvalidEntry},
		{"entry without reviewer", invalid, testMarkers, control, with, findings.Inconclusive, ReasonInvalidEntry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Decide(tt.entry, tt.markers, tt.control, tt.check)
			if v.Result != tt.result || v.Reason != tt.reason || v.Check != tt.entry.ID {
				t.Errorf("Decide = %+v, want %s %q", v, tt.result, tt.reason)
			}
			if err := v.Validate(); err != nil {
				t.Error(err)
			}
		})
	}
}

// Every combination of the markers seen in the check, what it expects and
// proves_reached, after a control that went as expected.
func TestMarkersSeen(t *testing.T) {
	for _, own := range []bool{false, true} {
		for _, control := range []bool{false, true} {
			for _, expect := range []Presence{Present, Absent} {
				for _, proves := range []bool{false, true} {
					e := example(t)
					e.Check.Expect.Marker, e.ProvesReached = expect, proves
					result, reason := findings.Refuted, ""
					switch {
					case control && !own:
						result, reason = findings.Inconclusive, ReasonCheckRepeatsControl
					case own == (expect == Present):
						result = findings.Confirmed
					case !proves:
						result, reason = findings.Inconclusive, ReasonReachNotProven
					}
					v := Decide(e, testMarkers, &Response{200, true, true}, &Response{200, own, control})
					if v.Result != result || v.Reason != reason {
						t.Errorf("own %v, control %v, expect %s, proves_reached %v: %+v, want %s %q", own, control, expect, proves, v, result, reason)
					}
					if got := strings.Contains(v.Detail, "control marker"); got != (control && !own) {
						t.Errorf("own %v, control %v: detail = %q", own, control, v.Detail)
					}
				}
			}
		}
	}
}

// Of all the combinations, only one may be refuted.
func TestRefutedNeedsEverything(t *testing.T) {
	responses := []*Response{nil}
	for _, status := range []int{-1, 0, 200, 204, 302, 404, 500, 1 << 40} {
		responses = append(responses, &Response{status, false, false}, &Response{status, true, false},
			&Response{status, false, true}, &Response{status, true, true})
	}
	refuted := 0
	for _, proves := range []bool{false, true} {
		e := example(t)
		e.ProvesReached = proves
		for _, control := range responses {
			for _, check := range responses {
				v := Decide(e, testMarkers, control, check)
				if err := v.Validate(); err != nil {
					t.Error(err)
				}
				if v.Result != findings.Refuted {
					continue
				}
				refuted++
				if !proves || *control != (Response{200, true, true}) || *check != (Response{200, false, false}) {
					t.Errorf("refuted with proves_reached %v: %s", proves, v.Detail)
				}
			}
		}
	}
	if refuted != 1 {
		t.Errorf("%d refuted results, want 1", refuted)
	}
}

func TestDetail(t *testing.T) {
	control := &Response{200, true, true}
	for want, check := range map[string]*Response{
		"no response":                                     nil,
		"HTTP 200, marker absent":                         {200, false, false},
		"HTTP 200, marker present":                        {200, true, true},
		"HTTP 200, marker absent, control marker present": {200, false, true},
	} {
		want = "control: HTTP 200, marker present; check: " + want
		if v := Decide(example(t), testMarkers, control, check); v.Detail != want {
			t.Errorf("detail = %q, want %q", v.Detail, want)
		}
	}
}

func TestSummarize(t *testing.T) {
	tests := []struct {
		body, marker, control string
		want                  Response
	}{
		{"a " + testMarker + " b", testMarker, testMarkers.Control, Response{200, true, false}},
		{"a " + testMarkers.Control + " b", testMarker, testMarkers.Control, Response{200, false, true}},
		{testMarker + testMarkers.Control, testMarker, testMarkers.Control, Response{200, true, true}},
		{testMarker, testMarker, testMarker, Response{200, true, true}},
		{testMarker[:len(testMarker)-1], testMarker, testMarkers.Control, Response{200, false, false}},
		{"", testMarker, testMarkers.Control, Response{200, false, false}},
		{"anything", "", "", Response{200, false, false}},
	}
	for _, tt := range tests {
		if got := Summarize(200, []byte(tt.body), tt.marker, tt.control); got != tt.want {
			t.Errorf("Summarize(%q, %q, %q) = %+v", tt.body, tt.marker, tt.control, got)
		}
	}
}

// The whole path with an invented package: load, fill, answer, summarize and
// decide. Nothing leaves the process.
func TestExample(t *testing.T) {
	type message struct {
		Text string `json:"text"`
		Note string `json:"note"`
	}
	answer := func(reply func(message) message) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var m message
			if err := json.NewDecoder(r.Body).Decode(&m); err != nil || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(reply(m))
		})
	}
	// It keeps the text of the control and repeats it in the check.
	var kept string
	repeat := func(m message) message {
		if m.Note == "" {
			kept = m.Text
		}
		return message{Text: m.Text, Note: kept}
	}
	tests := []struct {
		name    string
		handler http.Handler
		result  findings.ValidationResult
		reason  string
	}{
		{"returns everything", answer(func(m message) message { return m }), findings.Confirmed, ""},
		{"returns only the text", answer(func(m message) message { return message{Text: m.Text} }), findings.Refuted, ""},
		{"repeats the control", answer(repeat), findings.Inconclusive, ReasonCheckRepeatsControl},
		{"not found", http.NotFoundHandler(), findings.Inconclusive, ReasonControlUnexpectedStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := example(t)
			markers, err := NewMarkers()
			if err != nil {
				t.Fatal(err)
			}
			send := func(s Step, marker string) *Response {
				filled, err := s.Request.Fill(marker)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(filled.Method, "/", strings.NewReader(filled.Body))
				r.Header.Set("Content-Type", filled.ContentType)
				for _, h := range filled.Headers {
					r.Header.Set(h.Name, h.Value)
				}
				w := httptest.NewRecorder()
				tt.handler.ServeHTTP(w, r)
				body, err := io.ReadAll(w.Result().Body)
				if err != nil {
					t.Fatal(err)
				}
				summary := Summarize(w.Code, body, marker, markers.Control)
				return &summary
			}
			v := Decide(e, markers, send(e.Control, markers.Control), send(e.Check, markers.Check))
			if v.Result != tt.result || v.Reason != tt.reason || v.Check != "example-echo" {
				t.Errorf("Decide = %+v, want %s %q", v, tt.result, tt.reason)
			}
			if err := v.Validate(); err != nil || strings.Contains(v.Detail, "pim") {
				t.Errorf("validation %+v: %v", v, err)
			}
		})
	}
}
