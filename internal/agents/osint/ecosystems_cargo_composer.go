package osint

import "regexp"

func init() {
	registerExactVersion("crates.io", exactSemver)
	registerExactVersion("Packagist", exactComposer)
}

var composerReleasePattern = regexp.MustCompile(`(?i)^v?[0-9]+(?:\.[0-9]+){0,3}(?:[._-]?(?:stable|beta|b|rc|alpha|a|patch|pl|p)(?:[.-]?[0-9]+)*)?$`)

// exactComposer accepts a Composer release such as "1.2.3", "1.2.3.4" or
// "2.0.0-RC1". Constraints ("^1.2", "1.*") and dev builds ("dev-main",
// "1.x-dev", "1.2.3-dev") are not single releases.
func exactComposer(version string) bool {
	return composerReleasePattern.MatchString(version)
}
