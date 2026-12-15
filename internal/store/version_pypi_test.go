package store

import (
	"testing"
)

// pep440Ordered is the ordering example from PEP 440 ("Summary of permitted
// suffixes and relative ordering"), with local versions and an epoch added.
var pep440Ordered = []string{
	"1.0.dev456",
	"1.0a1",
	"1.0a2.dev456",
	"1.0a12.dev456",
	"1.0a12",
	"1.0b1.dev456",
	"1.0b2",
	"1.0b2.post345.dev456",
	"1.0b2.post345",
	"1.0rc1.dev456",
	"1.0rc1",
	"1.0",
	"1.0+abc.5",
	"1.0+abc.7",
	"1.0+5",
	"1.0.post456.dev34",
	"1.0.post456",
	"1.0.15",
	"1.1.dev1",
	"1.10",
	"2!0.1",
}

func TestPEP440Ordering(t *testing.T) {
	s := pep440Scheme{}
	parsed := make([]parsedVersion, len(pep440Ordered))
	for i, v := range pep440Ordered {
		p, ok := s.Parse(v)
		if !ok {
			t.Fatalf("Parse(%q) failed", v)
		}
		parsed[i] = p
	}
	for i := range parsed {
		for j := range parsed {
			want := compareInt(i, j)
			if got := s.Compare(parsed[i], parsed[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", pep440Ordered[i], pep440Ordered[j], got, want)
			}
		}
	}
}

func TestPEP440Normalization(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"1.0", "1"},
		{"1.0.0", "1"},
		{"v1.0", "1"},
		{"0!1.0", "1"},
		{"01.002.0", "1.2"},
		{"1.0RC1", "1rc1"},
		{"1.0rc1", "1rc1"},
		{"1.0c1", "1rc1"},
		{"1.0-pre1", "1rc1"},
		{"1.0.preview.1", "1rc1"},
		{"1.0alpha1", "1a1"},
		{"1.0-beta_2", "1b2"},
		{"1.0a", "1a0"},
		{"1.0-1", "1.post1"},
		{"1.0.post", "1.post0"},
		{"1.0rev2", "1.post2"},
		{"1.0r3", "1.post3"},
		{"1.0-dev", "1.dev0"},
		{"1.0.DEV1", "1.dev1"},
		{"1.0+Ubuntu-1_A", "1+ubuntu.1.a"},
		{"1.0+007", "1+7"},
		{" 2.10 ", "2.10"},
		{"1!2.0", "1!2"},
	} {
		if got := (pep440Scheme{}).Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "*", "1.0.*", ">=1.0", "==1.0", "1.0+", "1.0+a..b", "a1", "1.0foo", "1..0", "1.0-"} {
		if IsPEP440Version(bad) {
			t.Errorf("IsPEP440Version(%q) = true", bad)
		}
		if got := (pep440Scheme{}).Normalize(bad); got != bad {
			t.Errorf("Normalize(%q) = %q, want it unchanged", bad, got)
		}
	}
}

func TestMatchesPyPI(t *testing.T) {
	a := Affected{
		Package:  Package{"PyPI", "jinja2"},
		Ranges:   []Range{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "2.10.1"}}}},
		Versions: []string{"3.0.0rc1"},
	}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"2.10", true},
		{"2.10.0", true},
		{"2.9.6", true},
		{"2.10.1", false},
		{"2.11", false},
		{"2.10.1.dev0", true},
		{"2.10.1rc1", true},
		{"3.0rc1", true}, // exact list, other spelling
		{"3.0.0RC1", true},
		{"3.0", false},
		{"not-a-version", false},
	} {
		if got := matches(a, tc.version); got != tc.want {
			t.Errorf("matches(%s) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func FuzzParsePEP440(f *testing.F) {
	for _, v := range pep440Ordered {
		f.Add(v)
	}
	f.Add("1.0+Ubuntu-1_A")
	f.Add("v1.0-1")
	f.Fuzz(func(t *testing.T, v string) {
		p, ok := parsePEP440(v)
		if !ok {
			return
		}
		// The canonical form must parse back to an equal version.
		q, ok := parsePEP440(p.String())
		if !ok {
			t.Fatalf("canonical form %q of %q does not parse", p.String(), v)
		}
		if comparePEP440(p, q) != 0 || p.String() != q.String() {
			t.Fatalf("%q -> %q is not stable", v, p.String())
		}
	})
}
