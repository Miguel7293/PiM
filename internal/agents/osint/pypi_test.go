package osint

import "testing"

func TestPyPIExactVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"1.2.3", true},
		{"2.10", true},
		{"1.0rc1", true},
		{"1!2.0.post1.dev3+local.7", true},
		{"==1.0", false},
		{">=2.0", false},
		{"~=1.4", false},
		{"1.0.*", false},
		{"*", false},
		{"", false},
	} {
		if got := exactVersion("PyPI", tc.version); got != tc.want {
			t.Errorf("exactVersion(PyPI, %q) = %v, want %v", tc.version, got, tc.want)
		}
	}
}
