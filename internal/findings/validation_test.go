package findings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testDigest = "sha256:" + strings.Repeat("0a", 32)

func day(n int) *time.Time {
	at := time.Date(2026, 1, n, 3, 4, 5, 0, time.UTC)
	return &at
}

func withValidation(v *Validation) Finding {
	f := fixture()
	f.Validation = v
	return f
}

func storedValidation(t *testing.T, validations ...*Validation) *Validation {
	t.Helper()
	var s Set
	for _, v := range validations {
		if err := s.Add(withValidation(v)); err != nil {
			t.Fatal(err)
		}
	}
	return s.All()[0].Validation
}

func TestValidationFieldValidate(t *testing.T) {
	for name, v := range map[string]Validation{
		"confirmed":      {Result: Confirmed},
		"refuted":        {Result: Refuted},
		"inconclusive":   {Result: Inconclusive, Reason: "timeout"},
		"all fields":     {Result: Confirmed, Reason: "marker_seen", Check: "ghsa-aaaa-bbbb-cccc", ImageDigest: testDigest, AuthorizedBy: "José", At: day(1), Detail: "control 200, check 200, marker seen"},
		"one char":       {Result: Confirmed, Check: "1"},
		"longest code":   {Result: Confirmed, Check: strings.Repeat("a", 64)},
		"longest detail": {Result: Confirmed, Detail: strings.Repeat("a", MaxValidationDetail)},
	} {
		if err := withValidation(&v).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]Validation{
		"empty result":          {},
		"invalid result":        {Result: "safe"},
		"inconclusive no cause": {Result: Inconclusive},
		"digest no prefix":      {Result: Confirmed, ImageDigest: strings.Repeat("0a", 32)},
		"digest short":          {Result: Confirmed, ImageDigest: testDigest[:len(testDigest)-1]},
		"digest long":           {Result: Confirmed, ImageDigest: testDigest + "0"},
		"digest not hex":        {Result: Confirmed, ImageDigest: "sha256:" + strings.Repeat("zz", 32)},
		"digest other hash":     {Result: Confirmed, ImageDigest: "sha512:" + strings.Repeat("0a", 32)},
		"digest with name":      {Result: Confirmed, ImageDigest: "app@" + testDigest},
		"detail long":           {Result: Confirmed, Detail: strings.Repeat("a", MaxValidationDetail+1)},
		"detail lines":          {Result: Confirmed, Detail: "200\r\nSet-Cookie: a"},
	}
	for _, code := range []string{"Timed out.", "Timeout", "-a", ".a", "_a", "a b", "a/b", "a\n", "é", strings.Repeat("a", 65)} {
		bad[fmt.Sprintf("reason %q", code)] = Validation{Result: Inconclusive, Reason: code}
		bad[fmt.Sprintf("check %q", code)] = Validation{Result: Confirmed, Check: code}
	}
	for name, v := range bad {
		f := withValidation(&v)
		if f.Validate() == nil {
			t.Errorf("%s: accepted %+v", name, v)
		}
		var s Set
		if s.Add(f) == nil || len(s.All()) != 0 {
			t.Errorf("%s: added %+v", name, v)
		}
	}
}

func TestValidationCopies(t *testing.T) {
	var s Set
	newInput := func(result ValidationResult) *Validation {
		return &Validation{Result: result, Reason: "timeout", Check: "check-1", At: day(1)}
	}
	input := newInput(Inconclusive)
	if err := s.Add(withValidation(input)); err != nil {
		t.Fatal(err)
	}
	want := newInput(Inconclusive)
	check := func(when string) {
		t.Helper()
		if got := s.All()[0].Validation; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: stored validation = %+v", when, got)
		}
	}
	spoil := func(v *Validation) {
		v.Result = "spoiled"
		*v.At = time.Time{}
	}
	spoil(input)
	check("mutated input")
	spoil(s.All()[0].Validation)
	check("mutated All result")

	if s.Update("a", func(f *Finding) { spoil(f.Validation) }) == nil {
		t.Fatal("accepted invalid update")
	}
	check("failed update")
	var retained *Validation
	if err := s.Update("a", func(f *Finding) { retained = f.Validation }); err != nil {
		t.Fatal(err)
	}
	spoil(retained)
	check("mutated Update result")

	// A merge must not keep the caller's pointer either.
	stronger := newInput(Confirmed)
	if err := s.Add(withValidation(stronger)); err != nil {
		t.Fatal(err)
	}
	spoil(stronger)
	want = newInput(Confirmed)
	check("mutated merged input")
}

func TestValidationMerge(t *testing.T) {
	// Weakest first; within a result, the later date wins. Each one has fields
	// the others lack, so a mix would show.
	ordered := []*Validation{
		nil,
		{Result: Refuted, Check: "check-1"},
		{Result: Refuted, Detail: "control 200", At: day(5)},
		{Result: Inconclusive, Reason: "timeout", AuthorizedBy: "ana", At: day(2)},
		{Result: Inconclusive, Reason: "not_started", At: day(3)},
		{Result: Confirmed, ImageDigest: testDigest},
		{Result: Confirmed, Check: "check-2", At: day(1)},
	}
	for i, weak := range ordered {
		for _, strong := range ordered[i:] {
			for _, got := range []*Validation{storedValidation(t, weak, strong), storedValidation(t, strong, weak)} {
				if !reflect.DeepEqual(got, strong) {
					t.Errorf("merge of %+v and %+v = %+v", weak, strong, got)
				}
			}
		}
	}
	// Equally strong: any fixed choice, but whole and independent of order.
	a := &Validation{Result: Confirmed, Check: "a", At: day(1)}
	b := &Validation{Result: Confirmed, Check: "b", At: day(1)}
	if ab, ba := storedValidation(t, a, b), storedValidation(t, b, a); !reflect.DeepEqual(ab, a) || !reflect.DeepEqual(ba, a) {
		t.Errorf("tie depends on order: %+v and %+v", ab, ba)
	}
}

func TestValidationJSON(t *testing.T) {
	data, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "validation") {
		t.Fatalf("finding without validation mentions it: %s", data)
	}
	for want, v := range map[string]Validation{
		`{"result":"refuted"}`: {Result: Refuted},
		`{"result":"inconclusive","reason":"timeout","check":"check-1","image_digest":"` + testDigest +
			`","authorized_by":"ana","at":"2026-01-02T03:04:05Z","detail":"control 200"}`: {
			Result: Inconclusive, Reason: "timeout", Check: "check-1", ImageDigest: testDigest, AuthorizedBy: "ana", At: day(2), Detail: "control 200"},
	} {
		data, err := json.Marshal(withValidation(&v))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(data), fmt.Sprintf(`,"validation":%s}`, want)) {
			t.Errorf("got %s, want validation %s", data, want)
		}
		var back Finding
		if err := json.Unmarshal(data, &back); err != nil || !reflect.DeepEqual(back.Validation, &v) {
			t.Errorf("round trip = %+v, %v", back.Validation, err)
		}
	}
}
