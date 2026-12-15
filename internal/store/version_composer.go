package store

import (
	"regexp"
	"strings"
)

func init() {
	registerScheme("Packagist", composerScheme{})
}

// Stabilities in Composer's order.
const (
	composerDev = iota
	composerAlpha
	composerBeta
	composerRC
	composerStable
	composerPatch
)

var composerStabilityNames = map[int]string{composerDev: "dev", composerAlpha: "alpha", composerBeta: "beta", composerRC: "RC", composerPatch: "patch"}

var (
	composerPattern = regexp.MustCompile(`(?i)^v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:\.([0-9]+))?(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?[0-9]+)*))?([.-]?dev)?$`)
	digitsPattern   = regexp.MustCompile(`[0-9]+`)
)

// composerVersion is a version as Composer's VersionParser normalizes it:
// four numeric parts, a stability with optional numbers, and a "-dev" flag.
type composerVersion struct {
	parts     [4]string
	stability int
	number    []string
	dev       bool
}

// composerScheme orders Packagist versions like Composer:
// dev < alpha < beta < RC < stable < patch. Branch versions such as
// "dev-main" do not parse.
type composerScheme struct{}

func parseComposerVersion(v string) (composerVersion, bool) {
	v = strings.TrimSpace(v)
	// Build metadata does not take part in ordering.
	if base, _, ok := strings.Cut(v, "+"); ok {
		v = base
	}
	m := composerPattern.FindStringSubmatch(v)
	if m == nil {
		return composerVersion{}, false
	}
	var c composerVersion
	for i := range c.parts {
		c.parts[i] = trimZeros(m[i+1])
	}
	c.dev = m[7] != ""
	switch strings.ToLower(m[5]) {
	case "":
		c.stability = composerStable
		if c.dev {
			c.stability, c.dev = composerDev, false
		}
	case "stable":
		c.stability = composerStable
	case "alpha", "a":
		c.stability = composerAlpha
	case "beta", "b":
		c.stability = composerBeta
	case "rc":
		c.stability = composerRC
	case "patch", "pl", "p":
		c.stability = composerPatch
	}
	for _, n := range digitsPattern.FindAllString(m[6], -1) {
		c.number = append(c.number, trimZeros(n))
	}
	return c, true
}

func trimZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// Normalize writes v as Composer does ("v1.2.3" is "1.2.3.0", "1.0-b2" is
// "1.0.0.0-beta2"); strings outside the scheme are returned unchanged.
func (composerScheme) Normalize(v string) string {
	c, ok := parseComposerVersion(v)
	if !ok {
		return v
	}
	s := strings.Join(c.parts[:], ".")
	if c.stability != composerStable {
		s += "-" + composerStabilityNames[c.stability] + strings.Join(c.number, ".")
	}
	if c.dev {
		s += "-dev"
	}
	return s
}

func (composerScheme) Parse(v string) (parsedVersion, bool) {
	return parseComposerVersion(v)
}

func (composerScheme) Compare(a, b parsedVersion) int {
	x, y := a.(composerVersion), b.(composerVersion)
	for i := range x.parts {
		if c := compareNumber(x.parts[i], y.parts[i]); c != 0 {
			return c
		}
	}
	if x.stability != y.stability {
		if x.stability < y.stability {
			return -1
		}
		return 1
	}
	for i := 0; i < len(x.number) && i < len(y.number); i++ {
		if c := compareNumber(x.number[i], y.number[i]); c != 0 {
			return c
		}
	}
	if len(x.number) != len(y.number) {
		if len(x.number) < len(y.number) {
			return -1
		}
		return 1
	}
	if x.dev != y.dev {
		if x.dev {
			return -1
		}
		return 1
	}
	return 0
}
