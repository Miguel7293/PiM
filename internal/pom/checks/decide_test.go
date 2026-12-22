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

	with, without := &Response{200, true}, &Response{200, false}
	tests := []struct {
		name           string
		entry          Entry
		marker         string
		control, check *Response
		result         findings.ValidationResult
		reason         string
	}{
		{"effect", proven, testMarker, with, with, findings.Confirmed, ""},
		{"effect without proof of reach", unproven, testMarker, with, with, findings.Confirmed, ""},
		{"effect only in the check", silent, testMarker, without, with, findings.Confirmed, ""},
		{"effect by absence", removed, testMarker, with, without, findings.Confirmed, ""},
		{"no effect", proven, testMarker, with, without, findings.Refuted, ""},
		{"no effect by absence", removed, testMarker, with, with, findings.Refuted, ""},
		{"no effect without proof of reach", unproven, testMarker, with, without, findings.Inconclusive, ReasonReachNotProven},
		{"no effect with a silent control", silent, testMarker, without, without, findings.Inconclusive, ReasonReachNotProven},

		{"no responses", proven, testMarker, nil, nil, findings.Inconclusive, ReasonControlMissing},
		{"no control", proven, testMarker, nil, with, findings.Inconclusive, ReasonControlMissing},
		{"no check", proven, testMarker, with, nil, findings.Inconclusive, ReasonCheckMissing},
		{"empty control", proven, testMarker, &Response{}, without, findings.Inconclusive, ReasonControlUnexpectedStatus},
		{"empty check", proven, testMarker, with, &Response{}, findings.Inconclusive, ReasonCheckUnexpectedStatus},
		{"control status", proven, testMarker, &Response{404, true}, with, findings.Inconclusive, ReasonControlUnexpectedStatus},
		{"control without the marker", proven, testMarker, without, with, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"control with a marker nobody expected", silent, testMarker, with, with, findings.Inconclusive, ReasonControlUnexpectedMarker},
		{"check status", proven, testMarker, with, &Response{500, false}, findings.Inconclusive, ReasonCheckUnexpectedStatus},
		{"check status with the marker", proven, testMarker, with, &Response{500, true}, findings.Inconclusive, ReasonCheckUnexpectedStatus},

		{"no marker", proven, "", with, without, findings.Inconclusive, ReasonInvalidMarker},
		{"malformed marker", proven, "marker", with, with, findings.Inconclusive, ReasonInvalidMarker},
		{"entry that was not loaded", Entry{}, testMarker, with, without, findings.Inconclusive, ReasonInvalidEntry},
		{"entry without reviewer", invalid, testMarker, with, with, findings.Inconclusive, ReasonInvalidEntry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Decide(tt.entry, tt.marker, tt.control, tt.check)
			if v.Result != tt.result || v.Reason != tt.reason || v.Check != tt.entry.ID {
				t.Errorf("Decide = %+v, want %s %q", v, tt.result, tt.reason)
			}
			if err := v.Validate(); err != nil {
				t.Error(err)
			}
		})
	}
}

// Of all the combinations, only one may be refuted.
func TestRefutedNeedsEverything(t *testing.T) {
	responses := []*Response{nil}
	for _, status := range []int{-1, 0, 200, 204, 302, 404, 500, 1 << 40} {
		responses = append(responses, &Response{status, false}, &Response{status, true})
	}
	refuted := 0
	for _, proves := range []bool{false, true} {
		e := example(t)
		e.ProvesReached = proves
		for _, control := range responses {
			for _, check := range responses {
				v := Decide(e, testMarker, control, check)
				if err := v.Validate(); err != nil {
					t.Error(err)
				}
				if v.Result != findings.Refuted {
					continue
				}
				refuted++
				if !proves || *control != (Response{200, true}) || *check != (Response{200, false}) {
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
	v := Decide(example(t), testMarker, &Response{200, true}, nil)
	if want := "control: HTTP 200, marker present; check: no response"; v.Detail != want {
		t.Errorf("detail = %q, want %q", v.Detail, want)
	}
}

func TestSummarize(t *testing.T) {
	tests := []struct {
		body, marker string
		want         bool
	}{
		{"a " + testMarker + " b", testMarker, true},
		{testMarker[:len(testMarker)-1], testMarker, false},
		{"", testMarker, false},
		{"anything", "", false},
	}
	for _, tt := range tests {
		if got := Summarize(200, []byte(tt.body), tt.marker); got != (Response{200, tt.want}) {
			t.Errorf("Summarize(%q, %q) = %+v", tt.body, tt.marker, got)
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
	tests := []struct {
		name    string
		handler http.Handler
		result  findings.ValidationResult
		reason  string
	}{
		{"returns everything", answer(func(m message) message { return m }), findings.Confirmed, ""},
		{"returns only the text", answer(func(m message) message { return message{Text: m.Text} }), findings.Refuted, ""},
		{"not found", http.NotFoundHandler(), findings.Inconclusive, ReasonControlUnexpectedStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := example(t)
			marker, err := NewMarker()
			if err != nil {
				t.Fatal(err)
			}
			send := func(s Step) *Response {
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
				summary := Summarize(w.Code, body, marker)
				return &summary
			}
			v := Decide(e, marker, send(e.Control), send(e.Check))
			if v.Result != tt.result || v.Reason != tt.reason || v.Check != "example-echo" {
				t.Errorf("Decide = %+v, want %s %q", v, tt.result, tt.reason)
			}
			if err := v.Validate(); err != nil || strings.Contains(v.Detail, marker) {
				t.Errorf("validation %+v: %v", v, err)
			}
		})
	}
}
