package store

import (
	"regexp"
	"strings"
)

func init() {
	registerScheme("PyPI", pep440Scheme{})
}

// pep440Pattern is the PEP 440 version grammar, including the alternative
// spellings that normalize to the canonical form (Appendix B of PEP 440).
var pep440Pattern = regexp.MustCompile(`(?i)^\s*v?` +
	`(?:([0-9]+)!)?` + // epoch
	`([0-9]+(?:\.[0-9]+)*)` + // release
	`(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?([0-9]+)?)?` + // pre
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?` + // post
	`(?:[-_.]?(dev)[-_.]?([0-9]+)?)?` + // dev
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$`) // local

// pep440Version holds numbers as decimal strings without leading zeros, so
// arbitrarily long components compare correctly.
type pep440Version struct {
	epoch   string
	release []string // trailing zeros removed: 1.0 and 1.0.0 are equal
	pre     string   // "", "a", "b" or "rc"
	preN    string
	hasPost bool
	postN   string
	hasDev  bool
	devN    string
	local   []string // lowercased segments
}

// IsPEP440Version reports whether v is a valid PEP 440 version. Specifiers
// and wildcards such as ">=1.0" or "1.0.*" are not versions.
func IsPEP440Version(v string) bool {
	_, ok := parsePEP440(v)
	return ok
}

func trimNumber(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func parsePEP440(v string) (pep440Version, bool) {
	m := pep440Pattern.FindStringSubmatch(v)
	if m == nil {
		return pep440Version{}, false
	}
	p := pep440Version{epoch: trimNumber(m[1])}
	for _, part := range strings.Split(m[2], ".") {
		p.release = append(p.release, trimNumber(part))
	}
	for len(p.release) > 1 && p.release[len(p.release)-1] == "0" {
		p.release = p.release[:len(p.release)-1]
	}
	if m[3] != "" {
		switch strings.ToLower(m[3]) {
		case "a", "alpha":
			p.pre = "a"
		case "b", "beta":
			p.pre = "b"
		default: // c, pre, preview, rc
			p.pre = "rc"
		}
		p.preN = trimNumber(m[4])
	}
	if m[5] != "" || m[6] != "" {
		p.hasPost = true
		p.postN = trimNumber(m[5] + m[7])
	}
	if m[8] != "" {
		p.hasDev = true
		p.devN = trimNumber(m[9])
	}
	if m[10] != "" {
		for _, seg := range strings.FieldsFunc(strings.ToLower(m[10]), func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if numeric(seg) {
				seg = trimNumber(seg)
			}
			p.local = append(p.local, seg)
		}
	}
	return p, true
}

// String is the canonical form with trailing release zeros removed, so equal
// versions produce equal strings.
func (p pep440Version) String() string {
	var b strings.Builder
	if p.epoch != "0" {
		b.WriteString(p.epoch + "!")
	}
	b.WriteString(strings.Join(p.release, "."))
	if p.pre != "" {
		b.WriteString(p.pre + p.preN)
	}
	if p.hasPost {
		b.WriteString(".post" + p.postN)
	}
	if p.hasDev {
		b.WriteString(".dev" + p.devN)
	}
	if len(p.local) > 0 {
		b.WriteString("+" + strings.Join(p.local, "."))
	}
	return b.String()
}

// pep440Scheme orders PyPI versions as PEP 440 (and the packaging library) do.
type pep440Scheme struct{}

// Normalize lets OSV's exact versions list match "1.0", "1.0.0" and "1.0RC1"
// spellings of the same release.
func (pep440Scheme) Normalize(v string) string {
	if p, ok := parsePEP440(v); ok {
		return p.String()
	}
	return v
}

func (pep440Scheme) Parse(v string) (parsedVersion, bool) {
	p, ok := parsePEP440(v)
	return p, ok
}

func (pep440Scheme) Compare(a, b parsedVersion) int {
	return comparePEP440(a.(pep440Version), b.(pep440Version))
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func comparePEP440(a, b pep440Version) int {
	if c := compareNumber(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(a.release) || i < len(b.release); i++ {
		x, y := "0", "0"
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if c := compareNumber(x, y); c != 0 {
			return c
		}
	}
	// A bare dev release (1.0.dev1) sorts before every pre-release of 1.0;
	// a final or post release sorts after them.
	preRank := func(p pep440Version) int {
		switch {
		case p.pre == "" && !p.hasPost && p.hasDev:
			return 0
		case p.pre == "a":
			return 1
		case p.pre == "b":
			return 2
		case p.pre == "rc":
			return 3
		}
		return 4
	}
	if c := compareInt(preRank(a), preRank(b)); c != 0 {
		return c
	}
	if a.pre != "" {
		if c := compareNumber(a.preN, b.preN); c != 0 {
			return c
		}
	}
	if a.hasPost != b.hasPost {
		if a.hasPost {
			return 1
		}
		return -1
	}
	if c := compareNumber(a.postN, b.postN); a.hasPost && c != 0 {
		return c
	}
	if a.hasDev != b.hasDev {
		if a.hasDev {
			return -1
		}
		return 1
	}
	if c := compareNumber(a.devN, b.devN); a.hasDev && c != 0 {
		return c
	}
	return compareLocal(a.local, b.local)
}

// compareLocal follows PEP 440: numeric segments sort above alphanumeric
// ones, and a longer local version sorts above its own prefix.
func compareLocal(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		x, y := a[i], b[i]
		var c int
		switch {
		case numeric(x) && numeric(y):
			c = compareNumber(x, y)
		case numeric(x):
			c = 1
		case numeric(y):
			c = -1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return compareInt(len(a), len(b))
}
