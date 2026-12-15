package store

import (
	"fmt"
	"strings"
	"sync"
)

// parsedVersion is a version as a versionScheme understands it.
type parsedVersion any

// versionScheme orders the versions of one OSV ecosystem so that matches can
// evaluate ranges. Parse reports false for strings outside the scheme.
type versionScheme interface {
	Parse(v string) (parsedVersion, bool)
	Compare(a, b parsedVersion) int
}

// versionNormalizer is optionally implemented by a scheme whose ecosystem
// writes one version in several ways (Go's "v1.2.3" and "1.2.3"); matches
// compares the exact versions list after normalizing both sides.
type versionNormalizer interface {
	Normalize(v string) string
}

var (
	schemeMu sync.RWMutex
	schemes  = map[string]versionScheme{}
)

// registerScheme sets the version scheme of osvEcosystem. Without one,
// matches only honors the exact "versions" list of an advisory.
//
// To add an ecosystem, call registerScheme from init() in a new file.
func registerScheme(osvEcosystem string, s versionScheme) {
	if osvEcosystem == "" || s == nil {
		panic(fmt.Sprintf("store: invalid version scheme registration %q", osvEcosystem))
	}
	schemeMu.Lock()
	defer schemeMu.Unlock()
	if _, ok := schemes[osvEcosystem]; ok {
		panic(fmt.Sprintf("store: version scheme for %q registered twice", osvEcosystem))
	}
	schemes[osvEcosystem] = s
}

func schemeFor(osvEcosystem string) (versionScheme, bool) {
	schemeMu.RLock()
	defer schemeMu.RUnlock()
	s, ok := schemes[osvEcosystem]
	return s, ok
}

func init() {
	registerScheme("Go", semverScheme{trimV: true})
	registerScheme("npm", semverScheme{})
}

// semverScheme is SemVer 2.0.0; trimV accepts Go's leading "v".
type semverScheme struct{ trimV bool }

func (s semverScheme) Normalize(v string) string {
	if s.trimV {
		return strings.TrimPrefix(v, "v")
	}
	return v
}

func (s semverScheme) Parse(v string) (parsedVersion, bool) {
	return parseVersion(s.Normalize(v))
}

func (semverScheme) Compare(a, b parsedVersion) int {
	return compareVersion(a.(semanticVersion), b.(semanticVersion))
}
