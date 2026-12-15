package osint

import "testing"

func TestExactVersionCargoComposer(t *testing.T) {
	for _, tc := range []struct {
		eco, version string
		want         bool
	}{
		{"crates.io", "1.5.4", true},
		{"crates.io", "0.1.0-alpha.1", true},
		{"crates.io", "git:0.2.0", false},
		{"crates.io", "^1.5", false},
		{"Packagist", "7.4.4", true},
		{"Packagist", "1.2.3.4", true},
		{"Packagist", "2.0.0-RC1", true},
		{"Packagist", "1.0-beta2", true},
		{"Packagist", "dev-main", false},
		{"Packagist", "1.x-dev", false},
		{"Packagist", "1.2.3-dev", false},
		{"Packagist", "^7.4", false},
		{"Packagist", "1.2.*", false},
		{"Packagist", " 1.2.3", false},
	} {
		if got := exactVersion(tc.eco, tc.version); got != tc.want {
			t.Errorf("exactVersion(%q, %q) = %v, want %v", tc.eco, tc.version, got, tc.want)
		}
	}
}
