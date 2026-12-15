package osint

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// osvEcosystems maps recon's internal ecosystem names to OSV's. A dependency
// whose ecosystem is missing here, or has no exact-version check registered,
// is reported as an "unsupported ecosystem" gap.
//
// To add an ecosystem, add its row here (if missing) and, from init() in a new
// file, call registerExactVersion with its OSV name.
var osvEcosystems = map[string]string{
	"go":       "Go",
	"npm":      "npm",
	"pypi":     "PyPI",
	"maven":    "Maven",
	"cargo":    "crates.io",
	"composer": "Packagist",
}

var (
	exactMu       sync.RWMutex
	exactVersions = map[string]func(string) bool{}
)

// registerExactVersion sets the check deciding whether a version string of
// osvEcosystem pins one release (true) or is a range or tag (false).
func registerExactVersion(osvEcosystem string, exact func(string) bool) {
	if osvEcosystem == "" || exact == nil {
		panic(fmt.Sprintf("osint: invalid exact-version registration %q", osvEcosystem))
	}
	exactMu.Lock()
	defer exactMu.Unlock()
	if _, ok := exactVersions[osvEcosystem]; ok {
		panic(fmt.Sprintf("osint: exact-version check for %q registered twice", osvEcosystem))
	}
	exactVersions[osvEcosystem] = exact
}

func exactVersionCheck(osvEcosystem string) (func(string) bool, bool) {
	exactMu.RLock()
	defer exactMu.RUnlock()
	f, ok := exactVersions[osvEcosystem]
	return f, ok
}

// exactVersion reports whether version is exact under osvEcosystem's check;
// ecosystems without a check never have exact versions.
func exactVersion(osvEcosystem, version string) bool {
	f, ok := exactVersionCheck(osvEcosystem)
	return ok && f(version)
}

func init() {
	registerExactVersion("Go", func(v string) bool { return exactSemver(strings.TrimPrefix(v, "v")) })
	registerExactVersion("npm", exactSemver)
}

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// exactSemver accepts a strict SemVer 2.0.0 version.
func exactSemver(version string) bool {
	m := versionPattern.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	for _, part := range strings.Split(m[4], ".") {
		if len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "" {
			return false
		}
	}
	return true
}
