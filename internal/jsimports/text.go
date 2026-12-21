package jsimports

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
)

func (w *walker) text(n *gotreesitter.Node) string { return n.Text(w.src) }

// name returns an identifier with its unicode escapes resolved, so that
// "r\u0065quire" is seen as "require".
func (w *walker) name(n *gotreesitter.Node) string { return unescape(w.text(n)) }

// constant returns the value of a string literal or of a template without
// substitutions.
func (w *walker) constant(n *gotreesitter.Node) (string, bool) {
	n = w.unwrap(n)
	if n == nil {
		return "", false
	}
	switch w.kind(n) {
	case "template_string":
		if w.childOfKind(n, "template_substitution") != nil {
			return "", false
		}
	case "string":
	default:
		return "", false
	}
	text := w.text(n)
	if len(text) < 2 {
		return "", false
	}
	return unescape(text[1 : len(text)-1]), true
}

// unescape resolves JavaScript escape sequences.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i+1:])
		i += 1 + size
		switch c {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '\r':
			if strings.HasPrefix(s[i:], "\n") {
				i++
			}
		case '\n', '\u2028', '\u2029': // line continuation
		case 'x':
			i += writeHex(&b, s[i:], 2)
		case 'u':
			if strings.HasPrefix(s[i:], "{") {
				if end := strings.IndexByte(s[i:], '}'); end > 0 {
					writeHex(&b, s[i+1:i+end], end-1)
					i += end + 1
				}
				continue
			}
			i += writeHex(&b, s[i:], 4)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for end < len(s) && end < i+2 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(s[i-1:end], 8, 8); err == nil {
				b.WriteRune(rune(v))
				i = end
			} else { // "\777" is "\77" followed by "7"
				v, _ := strconv.ParseUint(s[i-1:end-1], 8, 8)
				b.WriteRune(rune(v))
				i = end - 1
			}
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// writeHex writes the character with the hexadecimal code in the first digits
// bytes of s and returns how many bytes it used.
func writeHex(b *strings.Builder, s string, digits int) int {
	if digits > len(s) {
		return 0
	}
	v, err := strconv.ParseUint(s[:digits], 16, 32)
	if err != nil {
		return 0
	}
	b.WriteRune(rune(v))
	return digits
}
