package osint

import "strings"

func init() {
	registerExactVersion("Maven", exactMaven)
}

// exactMaven accepts a single Maven version. Ranges ("[1.0,2.0)"), unresolved
// property references ("${x}"), the LATEST/RELEASE metaversions and empty
// versions do not pin one release.
func exactMaven(version string) bool {
	if version == "" || len(version) > 256 || strings.ContainsAny(version, "[](),${} \t\r\n") {
		return false
	}
	switch strings.ToUpper(version) {
	case "LATEST", "RELEASE":
		return false
	}
	return true
}
