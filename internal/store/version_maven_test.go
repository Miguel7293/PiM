package store

import "testing"

func mavenCompare(t *testing.T, a, b string) int {
	t.Helper()
	s := mavenScheme{}
	pa, ok := s.Parse(a)
	if !ok {
		t.Fatalf("Parse(%q) failed", a)
	}
	pb, ok := s.Parse(b)
	if !ok {
		t.Fatalf("Parse(%q) failed", b)
	}
	return s.Compare(pa, pb)
}

// assertMavenOrder checks every pair, as Maven's ComparableVersionTest does.
func assertMavenOrder(t *testing.T, versions []string) {
	t.Helper()
	for i := range versions {
		for j := range versions {
			want := sign(i - j)
			if got := mavenCompare(t, versions[i], versions[j]); got != want {
				t.Errorf("compare(%q, %q) = %d, want %d", versions[i], versions[j], got, want)
			}
		}
	}
}

// The orderings and equalities below come from Maven's ComparableVersion
// documentation and its ComparableVersionTest.
func TestMavenQualifierOrder(t *testing.T) {
	assertMavenOrder(t, []string{"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11",
		"1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1",
		"1-1-snapshot", "1-1", "1-2", "1-123"})
}

func TestMavenNumberOrder(t *testing.T) {
	assertMavenOrder(t, []string{"2.0", "2-1", "2.0.a", "2.0.0.a", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c",
		"2.1-1", "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a",
		"11b", "11c", "11m"})
}

func TestMavenEquality(t *testing.T) {
	for _, group := range [][]string{
		{"1", "1.0", "1.0.0", "1-0", "1-ga", "1-final", "1-release", "1.ga", "1.final", "1-GA", "1-FINAL", "1-RELEASE"},
		{"1a1", "1-a1", "1-alpha-1", "1alpha1", "1A1", "1-ALPHA-1"},
		{"1b2", "1-b2", "1-beta-2", "1beta2"},
		{"1m3", "1-m3", "1-milestone-3", "1milestone3"},
		{"1rc", "1cr", "1-rc", "1-cr", "1RC", "1CR"},
		{"1x", "1-x", "1X"},
		{"1-snapshot", "1-SNAPSHOT", "1.0-SNAPSHOT"},
		{"2.0.01", "2.0.1"},
	} {
		for _, a := range group {
			for _, b := range group {
				if got := mavenCompare(t, a, b); got != 0 {
					t.Errorf("compare(%q, %q) = %d, want 0", a, b, got)
				}
			}
		}
	}
}

func TestMavenRealWorldOrder(t *testing.T) {
	assertMavenOrder(t, []string{"2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0", "2.0.1", "2.12.1", "2.12.2", "2.13.0",
		"2.14.1", "2.15.0", "2.17.1"})
	assertMavenOrder(t, []string{"2.9.8", "2.9.9", "2.9.9.1", "2.9.10", "2.9.10.8", "2.10.0-rc1", "2.10.0", "2.10.0.pr1"})
	assertMavenOrder(t, []string{"3.0.0-M1", "3.0.0-RC1", "3.0.0-SNAPSHOT", "3.0.0", "3.0.0-SP1"})
	if mavenCompare(t, "123456789012345678901234567890", "123456789012345678901234567891") >= 0 {
		t.Error("big integers compare wrongly")
	}
}

func TestMavenParseRejectsNonVersions(t *testing.T) {
	for _, v := range []string{"", "[1.0,2.0)", "(,1.0]", "${log4j.version}", "1.0 2.0", string(make([]byte, 300))} {
		if _, ok := (mavenScheme{}).Parse(v); ok {
			t.Errorf("Parse(%q) accepted", v)
		}
	}
}

func TestMatchesMavenRanges(t *testing.T) {
	a := Affected{Package: Package{"Maven", "org.apache.logging.log4j:log4j-core"}, Ranges: []Range{
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.13.0"}, {"fixed": "2.15.0"}}},
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.0-beta9"}, {"fixed": "2.12.2"}}},
	}}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"2.0-beta8", false}, {"2.0-beta9", true}, {"2.0", true}, {"2.12.1", true}, {"2.12.2", false},
		{"2.13.0", true}, {"2.14.1", true}, {"2.15.0", false}, {"2.15", false}, {"2.15.0-rc1", true},
	} {
		if got := matches(a, tc.version); got != tc.want {
			t.Errorf("matches(%s) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func FuzzMavenVersionCompare(f *testing.F) {
	for _, seed := range []string{"1", "1.0-alpha-1", "2.0.0.a", "1-1-snapshot", "11c", "1--2..3", "-", "."} {
		f.Add(seed, "1.0")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		s := mavenScheme{}
		pa, okA := s.Parse(a)
		pb, okB := s.Parse(b)
		if !okA || !okB {
			return
		}
		if s.Compare(pa, pa) != 0 {
			t.Fatalf("compare(%q, %q) != 0", a, a)
		}
		if s.Compare(pa, pb) != -s.Compare(pb, pa) {
			t.Fatalf("compare(%q, %q) is not antisymmetric", a, b)
		}
	})
}
