package store

import "testing"

func TestCratesIOMatches(t *testing.T) {
	a := Affected{
		Package: Package{Ecosystem: "crates.io", Name: "smallvec"},
		Ranges:  []Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0.6.3"}, {"fixed": "0.6.14"}, {"introduced": "1.0.0"}, {"fixed": "1.6.1"}}}},
	}
	for version, want := range map[string]bool{
		"0.6.2":        false,
		"0.6.13":       true,
		"1.0.0-alpha1": false,
		"1.6.0":        true,
		"1.6.1":        false,
		"v1.6.0":       false,
	} {
		if got := matches(a, version); got != want {
			t.Errorf("matches(%q) = %v, want %v", version, got, want)
		}
	}
}
