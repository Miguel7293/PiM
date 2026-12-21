package findings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func at(file string, line int) []UsageLocation { return []UsageLocation{{File: file, Line: line}} }

func withUsage(u *Usage) Finding {
	f := fixture()
	f.Usage = u
	return f
}

func stored(t *testing.T, usages ...*Usage) *Usage {
	t.Helper()
	var s Set
	for _, u := range usages {
		if err := s.Add(withUsage(u)); err != nil {
			t.Fatal(err)
		}
	}
	return s.All()[0].Usage
}

func TestUsageValidation(t *testing.T) {
	ok := at("src/a.js", 1)
	for name, u := range map[string]Usage{
		"function":        {State: FunctionUsed, Function: "template", Locations: ok},
		"package":         {State: PackageUsed, Locations: ok},
		"via":             {State: ViaDependency, Via: "express", Locations: ok},
		"not found":       {State: NotFound, Function: "template"},
		"unknown":         {State: UsageUnknown, Reason: "parse_error"},
		"dots in name":    {State: PackageUsed, Locations: at("src/a..b/[...slug].js", 1)},
		"cut locations":   {State: PackageUsed, Locations: ok, LocationsTotal: 2},
		"non-ASCII names": {State: PackageUsed, Locations: at("src/año nuevo.js", 1)},
	} {
		if err := withUsage(&u).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, u := range map[string]Usage{
		"empty state":             {},
		"invalid state":           {State: "used", Locations: ok},
		"function without name":   {State: FunctionUsed, Locations: ok},
		"function blank name":     {State: FunctionUsed, Function: " ", Locations: ok},
		"function no location":    {State: FunctionUsed, Function: "template"},
		"package no location":     {State: PackageUsed},
		"via without name":        {State: ViaDependency, Locations: ok},
		"via no location":         {State: ViaDependency, Via: "express"},
		"not found with location": {State: NotFound, Locations: ok},
		"not found with total":    {State: NotFound, LocationsTotal: 3},
		"unknown no reason":       {State: UsageUnknown},
		"reason is a sentence":    {State: UsageUnknown, Reason: "Could not parse."},
		"line zero":               {State: PackageUsed, Locations: at("a.js", 0)},
		"line negative":           {State: PackageUsed, Locations: at("a.js", -1)},
		"second location bad":     {State: PackageUsed, Locations: append(at("a.js", 1), UsageLocation{})},
		"total not above list":    {State: PackageUsed, Locations: ok, LocationsTotal: 1},
		"total negative":          {State: PackageUsed, Locations: ok, LocationsTotal: -1},
	} {
		if withUsage(&u).Validate() == nil {
			t.Errorf("%s: accepted %+v", name, u)
		}
	}
	for _, file := range []string{"", "/etc/passwd", "C:/a.js", "c:a.js", `C:\a.js`, `\\server\share\a.js`, "//server/share/a.js",
		"..", "../a.js", "src/../a.js", "src/..", `src\a.js`, "a\nb.js", "a\x00.js", "a\x7f.js", "a\u0085.js"} {
		f := withUsage(&Usage{State: PackageUsed, Locations: at(file, 1)})
		err := f.Validate()
		if err == nil {
			t.Errorf("accepted path %q", file)
		} else if len(file) > 2 && strings.Contains(err.Error(), file) {
			t.Errorf("error quotes path %q: %v", file, err)
		}
		var s Set
		if s.Add(f) == nil || len(s.All()) != 0 {
			t.Errorf("added path %q", file)
		}
	}
}

func TestUsageCopies(t *testing.T) {
	var s Set
	input := &Usage{State: FunctionUsed, Function: "template", Locations: at("a.js", 1)}
	if err := s.Add(withUsage(input)); err != nil {
		t.Fatal(err)
	}
	want := Usage{State: FunctionUsed, Function: "template", Locations: at("a.js", 1)}
	check := func(when string) {
		t.Helper()
		if got := s.All()[0].Usage; !reflect.DeepEqual(*got, want) {
			t.Fatalf("%s: stored usage = %+v", when, *got)
		}
	}
	spoil := func(u *Usage) {
		u.State = "spoiled"
		u.Locations[0].File = "spoiled"
	}
	spoil(input)
	check("mutated input")
	spoil(s.All()[0].Usage)
	check("mutated All result")

	if s.Update("a", func(f *Finding) { spoil(f.Usage) }) == nil {
		t.Fatal("accepted invalid update")
	}
	check("failed update")
	var retained *Usage
	if err := s.Update("a", func(f *Finding) { retained = f.Usage }); err != nil {
		t.Fatal(err)
	}
	spoil(retained)
	check("mutated Update result")

	// A merge must not keep the caller's pointer either.
	stronger := &Usage{State: FunctionUsed, Function: "template", Locations: append(at("a.js", 1), at("b.js", 2)...)}
	if err := s.Add(withUsage(stronger)); err != nil {
		t.Fatal(err)
	}
	spoil(stronger)
	want.Locations = append(at("a.js", 1), at("b.js", 2)...)
	check("mutated merged input")
}

func TestUsageMerge(t *testing.T) {
	// Weakest first; within a state, more locations win.
	ordered := []*Usage{
		nil,
		{State: NotFound, Function: "template"},
		{State: UsageUnknown, Reason: "parse_error"},
		{State: ViaDependency, Via: "express", Locations: append(at("a.js", 1), at("b.js", 1)...)},
		{State: PackageUsed, Locations: at("a.js", 1)},
		{State: FunctionUsed, Function: "template", Locations: at("z.js", 1)},
		{State: FunctionUsed, Function: "merge", Locations: append(at("z.js", 1), at("z.js", 2)...)},
	}
	for i, weak := range ordered {
		for _, strong := range ordered[i:] {
			for _, got := range []*Usage{stored(t, weak, strong), stored(t, strong, weak)} {
				if !reflect.DeepEqual(got, strong) {
					t.Errorf("merge of %+v and %+v = %+v", weak, strong, got)
				}
			}
		}
	}
	// Equally strong: any fixed choice, but whole and independent of order.
	a := &Usage{State: PackageUsed, Locations: at("a.js", 1)}
	b := &Usage{State: PackageUsed, Locations: at("b.js", 1)}
	if ab, ba := stored(t, a, b), stored(t, b, a); !reflect.DeepEqual(ab, a) || !reflect.DeepEqual(ba, a) {
		t.Errorf("tie depends on order: %+v and %+v", ab, ba)
	}
}

func TestUsageLocationsOrderAndLimit(t *testing.T) {
	got := stored(t, &Usage{State: PackageUsed, Locations: []UsageLocation{{"b.js", 1}, {"a.js", 10}, {"a.js", 2}, {"b.js", 1}}})
	if want := []UsageLocation{{"a.js", 2}, {"a.js", 10}, {"b.js", 1}}; !reflect.DeepEqual(got.Locations, want) || got.LocationsTotal != 0 {
		t.Fatalf("locations = %+v, total %d", got.Locations, got.LocationsTotal)
	}

	many := &Usage{State: PackageUsed}
	for line := MaxUsageLocations + 5; line > 0; line-- {
		many.Locations = append(many.Locations, UsageLocation{"a.js", line}, UsageLocation{"a.js", line})
	}
	got = stored(t, many)
	if len(got.Locations) != MaxUsageLocations || got.LocationsTotal != MaxUsageLocations+5 {
		t.Fatalf("kept %d of %d", len(got.Locations), got.LocationsTotal)
	}
	for i, l := range got.Locations {
		if l.Line != i+1 {
			t.Fatalf("location %d = %+v", i, l)
		}
	}
	// Storing a cut usage again, as when a scan is reloaded, keeps the total.
	if again := stored(t, got); !reflect.DeepEqual(again, got) {
		t.Fatalf("reload changed usage: %+v", again)
	}
	if exact := stored(t, &Usage{State: PackageUsed, Locations: got.Locations}); exact.LocationsTotal != 0 {
		t.Fatalf("total set without a cut: %d", exact.LocationsTotal)
	}
}

func TestUsageJSON(t *testing.T) {
	data, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "usage") {
		t.Fatalf("finding without usage mentions it: %s", data)
	}
	for want, u := range map[string]Usage{
		`{"state":"function_used","function":"template","locations":[{"file":"src/a.js","line":3}],"locations_total":40}`: {
			State: FunctionUsed, Function: "template", Locations: at("src/a.js", 3), LocationsTotal: 40},
		`{"state":"via_dependency","via":"express","locations":[{"file":"a.js","line":1}]}`: {
			State: ViaDependency, Via: "express", Locations: at("a.js", 1)},
		`{"state":"unknown","reason":"parse_error"}`: {State: UsageUnknown, Reason: "parse_error"},
	} {
		data, err := json.Marshal(withUsage(&u))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(data), fmt.Sprintf(`,"usage":%s}`, want)) {
			t.Errorf("got %s, want usage %s", data, want)
		}
		var back Finding
		if err := json.Unmarshal(data, &back); err != nil || !reflect.DeepEqual(*back.Usage, u) {
			t.Errorf("round trip = %+v, %v", back.Usage, err)
		}
	}
}
