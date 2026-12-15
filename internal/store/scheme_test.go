package store

import (
	"strconv"
	"strings"
	"testing"
)

// releaseScheme orders "r<N>" versions, a scheme only this test knows.
type releaseScheme struct{}

func (releaseScheme) Parse(v string) (parsedVersion, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(v, "r"))
	return n, err == nil && strings.HasPrefix(v, "r")
}
func (releaseScheme) Compare(a, b parsedVersion) int { return a.(int) - b.(int) }

func TestMatchesUsesRegisteredScheme(t *testing.T) {
	registerScheme("PimTest", releaseScheme{})
	defer func() {
		schemeMu.Lock()
		delete(schemes, "PimTest")
		schemeMu.Unlock()
	}()
	ranges := []Range{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "r10"}, {"fixed": "r20"}}}}
	for _, tc := range []struct {
		version string
		want    bool
	}{{"r9", false}, {"r10", true}, {"r15", true}, {"r20", false}, {"r100", false}, {"x15", false}} {
		a := Affected{Package: Package{"PimTest", "demo"}, Ranges: ranges}
		if got := matches(a, tc.version); got != tc.want {
			t.Errorf("matches(%s) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func TestMatchesWithoutSchemeUsesExactListOnly(t *testing.T) {
	a := Affected{
		Package:  Package{"NoScheme", "demo"},
		Ranges:   []Range{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}}}},
		Versions: []string{"1.0.0"},
	}
	for _, tc := range []struct {
		version string
		want    bool
	}{{"1.0.0", true}, {"v1.0.0", false}, {"1.5.0", false}, {"0", false}} {
		if got := matches(a, tc.version); got != tc.want {
			t.Errorf("matches(%s) = %v, want %v", tc.version, got, tc.want)
		}
	}
}
