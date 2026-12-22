package authz

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxActor = 200
	maxRoute = 1024
)

func validProjectID(id string) bool { return isLowerHex(id, 12) }

func validRunID(id string) bool { return isLowerHex(id, 32) }

func validFindingID(id string) bool { return isLowerHex(id, 32) }

// validImage accepts only a digest: a tag can point to another image later.
func validImage(digest string) bool {
	hexDigits, ok := strings.CutPrefix(digest, "sha256:")
	return ok && isLowerHex(hexDigits, 64)
}

// validActor requires one visible line, since it is shown in a terminal.
func validActor(name string) bool {
	return len(name) <= maxActor && utf8.ValidString(name) && strings.TrimSpace(name) != "" &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

const routeChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@%/"

// ValidRoute reports whether route is one that an authorization can hold.
func ValidRoute(route string) bool { return validRoute(route) }

// validRoute accepts only an absolute path made of the characters RFC 3986
// allows in one. That leaves no room for a scheme, a host, a query, a fragment,
// a backslash or a control character, and the decoded form is checked as well
// because the application will decode it.
func validRoute(route string) bool {
	if len(route) > maxRoute || !strings.HasPrefix(route, "/") ||
		strings.ContainsFunc(route, func(r rune) bool { return !strings.ContainsRune(routeChars, r) }) {
		return false
	}
	decoded, err := url.PathUnescape(route)
	if err != nil || !utf8.ValidString(decoded) {
		return false
	}
	if strings.Contains(decoded, "//") || strings.Contains(decoded, `\`) || strings.ContainsFunc(decoded, unicode.IsControl) {
		return false
	}
	for segment := range strings.SplitSeq(decoded, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
