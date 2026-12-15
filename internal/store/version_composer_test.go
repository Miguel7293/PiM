package store

import "testing"

func TestComposerNormalize(t *testing.T) {
	s := composerScheme{}
	for in, want := range map[string]string{
		"v1.2.3":          "1.2.3.0",
		"1.2.3":           "1.2.3.0",
		"1.2":             "1.2.0.0",
		"1.2.3.4":         "1.2.3.4",
		"01.02.0":         "1.2.0.0",
		"1.0-b2":          "1.0.0.0-beta2",
		"1.0.0-RC1":       "1.0.0.0-RC1",
		"1.0.0rc1":        "1.0.0.0-RC1",
		"1.0.0-alpha.3":   "1.0.0.0-alpha3",
		"1.0.0-pl1":       "1.0.0.0-patch1",
		"1.0.0-dev":       "1.0.0.0-dev",
		"1.0.0-beta1-dev": "1.0.0.0-beta1-dev",
		"1.0.0+build.5":   "1.0.0.0",
		"dev-main":        "dev-main",
		"^1.2":            "^1.2",
	} {
		if got := s.Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestComposerCompare(t *testing.T) {
	s := composerScheme{}
	// Each version is lower than the next one.
	ordered := []string{
		"0", "1.0.0-dev", "1.0.0-alpha", "1.0.0-alpha2", "1.0.0-beta1-dev", "1.0.0-beta1",
		"1.0.0-RC1", "1.0.0-RC2", "1.0.0", "1.0.0-patch1", "1.0.0.1", "1.0.1", "1.10.0", "v2.0",
	}
	for i := 0; i+1 < len(ordered); i++ {
		a, okA := s.Parse(ordered[i])
		b, okB := s.Parse(ordered[i+1])
		if !okA || !okB {
			t.Fatalf("parse %q/%q failed", ordered[i], ordered[i+1])
		}
		if s.Compare(a, b) >= 0 || s.Compare(b, a) <= 0 {
			t.Errorf("%q should be lower than %q", ordered[i], ordered[i+1])
		}
	}
	for _, pair := range [][2]string{{"1.2.3", "v1.2.3.0"}, {"1.0-b2", "1.0.0-beta.2"}, {"1.0.0-RC1", "1.0.0rc1"}} {
		a, _ := s.Parse(pair[0])
		b, _ := s.Parse(pair[1])
		if s.Compare(a, b) != 0 {
			t.Errorf("%q and %q should be equal", pair[0], pair[1])
		}
	}
	for _, bad := range []string{"", "dev-main", "1.x-dev", "^1.2", "1.2.*", "1.2.3.4.5", "latest"} {
		if _, ok := s.Parse(bad); ok {
			t.Errorf("Parse(%q) succeeded", bad)
		}
	}
}

func TestPackagistMatches(t *testing.T) {
	a := Affected{
		Package:  Package{Ecosystem: "Packagist", Name: "symfony/http-foundation"},
		Ranges:   []Range{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "5.4.46"}, {"introduced": "6.0.0"}, {"fixed": "6.4.14"}}}},
		Versions: []string{"v7.1.0"},
	}
	for version, want := range map[string]bool{
		"5.4.45":      true,
		"v5.4.45":     true,
		"5.4.46":      false,
		"6.0.0-BETA1": false,
		"6.4.13":      true,
		"7.1.0":       true,
		"7.1.1":       false,
		"dev-main":    false,
	} {
		if got := matches(a, version); got != want {
			t.Errorf("matches(%q) = %v, want %v", version, got, want)
		}
	}
}
