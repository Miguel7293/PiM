package store

import (
	"strings"
)

func init() {
	registerScheme("Maven", mavenScheme{})
}

// maxMavenVersionLength bounds the work done on an untrusted version string.
const maxMavenVersionLength = 256

// mavenScheme orders versions as Maven's ComparableVersion does: "1.0" equals
// "1.0.0", qualifiers rank alpha < beta < milestone < rc < snapshot < release
// < sp, unknown qualifiers sort after sp alphabetically, and a transition
// between digits and letters separates items like a hyphen.
type mavenScheme struct{}

func (mavenScheme) Parse(v string) (parsedVersion, bool) {
	if v == "" || len(v) > maxMavenVersionLength || strings.ContainsAny(v, "[](),${} \t\r\n") {
		return nil, false
	}
	return parseMavenVersion(v), true
}

func (mavenScheme) Compare(a, b parsedVersion) int {
	return a.(mavenItem).compare(b.(mavenItem))
}

// mavenItem is one element of a parsed version: an integer, a qualifier or a
// nested list (opened by "-" or a digit/letter transition).
type mavenItem struct {
	kind  mavenKind
	num   string // integer without leading zeros; "" is zero
	str   string // qualifier, already aliased
	items []mavenItem
}

type mavenKind int

const (
	mavenInt mavenKind = iota
	mavenString
	mavenList
)

var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

var mavenAliases = map[string]string{"ga": "", "final": "", "release": "", "cr": "rc"}

// releaseQualifier is the rank of the empty qualifier in mavenQualifiers.
const releaseQualifier = "5"

func newMavenInt(digits string) mavenItem {
	return mavenItem{kind: mavenInt, num: strings.TrimLeft(digits, "0")}
}

func newMavenString(value string, followedByDigit bool) mavenItem {
	if followedByDigit && len(value) == 1 {
		switch value {
		case "a":
			value = "alpha"
		case "b":
			value = "beta"
		case "m":
			value = "milestone"
		}
	}
	if alias, ok := mavenAliases[value]; ok {
		value = alias
	}
	return mavenItem{kind: mavenString, str: value}
}

func mavenParseItem(isDigit bool, s string) mavenItem {
	if isDigit {
		return newMavenInt(s)
	}
	return newMavenString(s, false)
}

// parseMavenVersion follows ComparableVersion.parseVersion of Maven 3.
func parseMavenVersion(version string) mavenItem {
	version = strings.ToLower(version)
	root := &mavenItem{kind: mavenList}
	list := root
	stack := []*mavenItem{root}
	push := func() {
		list.items = append(list.items, mavenItem{kind: mavenList})
		list = &list.items[len(list.items)-1]
		stack = append(stack, list)
	}
	isDigit := false
	start := 0
	for i := 0; i < len(version); i++ {
		c := version[i]
		switch {
		case c == '.':
			if i == start {
				list.items = append(list.items, newMavenInt("0"))
			} else {
				list.items = append(list.items, mavenParseItem(isDigit, version[start:i]))
			}
			start = i + 1
		case c == '-':
			if i == start {
				list.items = append(list.items, newMavenInt("0"))
			} else {
				list.items = append(list.items, mavenParseItem(isDigit, version[start:i]))
			}
			start = i + 1
			push()
		case c >= '0' && c <= '9':
			if !isDigit && i > start {
				list.items = append(list.items, newMavenString(version[start:i], true))
				start = i
				push()
			}
			isDigit = true
		default:
			if isDigit && i > start {
				list.items = append(list.items, mavenParseItem(true, version[start:i]))
				start = i
				push()
			}
			isDigit = false
		}
	}
	if len(version) > start {
		list.items = append(list.items, mavenParseItem(isDigit, version[start:]))
	}
	// Normalize innermost lists first, as Maven pops its stack.
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return *root
}

// normalize drops trailing null items (zeros, release qualifiers and empty
// lists), stopping at the first non-null item that is not a list.
func (l *mavenItem) normalize() {
	for i := len(l.items) - 1; i >= 0; i-- {
		item := l.items[i]
		if item.isNull() {
			l.items = append(l.items[:i], l.items[i+1:]...)
		} else if item.kind != mavenList {
			break
		}
	}
}

func (it mavenItem) isNull() bool {
	switch it.kind {
	case mavenInt:
		return it.num == ""
	case mavenString:
		return it.str == ""
	default:
		return len(it.items) == 0
	}
}

func mavenQualifierRank(q string) string {
	for i, known := range mavenQualifiers {
		if q == known {
			return string(rune('0' + i))
		}
	}
	return "7-" + q
}

// compareToNull compares it with an absent item, as Maven's compareTo(null).
func (it mavenItem) compareToNull() int {
	switch it.kind {
	case mavenInt:
		if it.num == "" {
			return 0
		}
		return 1
	case mavenString:
		return strings.Compare(mavenQualifierRank(it.str), releaseQualifier)
	default:
		if len(it.items) == 0 {
			return 0
		}
		return it.items[0].compareToNull()
	}
}

func (it mavenItem) compare(other mavenItem) int {
	switch it.kind {
	case mavenInt:
		switch other.kind {
		case mavenInt:
			if len(it.num) != len(other.num) {
				return sign(len(it.num) - len(other.num))
			}
			return strings.Compare(it.num, other.num)
		default:
			return 1
		}
	case mavenString:
		switch other.kind {
		case mavenString:
			return strings.Compare(mavenQualifierRank(it.str), mavenQualifierRank(other.str))
		default:
			return -1
		}
	default:
		switch other.kind {
		case mavenInt:
			return -1
		case mavenString:
			return 1
		}
		for i := 0; i < len(it.items) || i < len(other.items); i++ {
			var c int
			switch {
			case i >= len(it.items):
				c = -other.items[i].compareToNull()
			case i >= len(other.items):
				c = it.items[i].compareToNull()
			default:
				c = it.items[i].compare(other.items[i])
			}
			if c != 0 {
				return c
			}
		}
		return 0
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
