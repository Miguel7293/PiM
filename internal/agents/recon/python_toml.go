package recon

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// tomlTable is a parsed TOML table. Values are string, bool, tomlScalar,
// []any or tomlTable; an array of tables is a []any of tomlTable.
type tomlTable map[string]any

// tomlScalar is a number or date kept as its source text: the Python
// manifests never need its value.
type tomlScalar string

// maxTOMLDepth bounds nesting of arrays and inline tables in untrusted input.
const maxTOMLDepth = 32

// cancelCheckLines is how many lines the manifest readers consume between
// checks for a cancelled scan.
const cancelCheckLines = 4096

// parseTOML is a minimal TOML reader for poetry.lock, uv.lock and
// pyproject.toml. It supports tables, arrays of tables, dotted and quoted
// keys, all four string forms, arrays and inline tables; anything else
// (such as a local date-time written with a space) is an error naming the line.
func parseTOML(data []byte) (tomlTable, error) {
	return parseTOMLContext(context.Background(), data)
}

// parseTOMLContext is parseTOML that stops early when ctx is cancelled.
func parseTOMLContext(ctx context.Context, data []byte) (tomlTable, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("toml: invalid UTF-8")
	}
	p := &tomlParser{ctx: ctx, s: strings.TrimPrefix(string(data), "\ufeff"), line: 1}
	root := tomlTable{}
	if err := p.document(root); err != nil {
		return nil, fmt.Errorf("toml line %d: %w", p.line, err)
	}
	return root, nil
}

type tomlParser struct {
	ctx       context.Context
	s         string
	i         int
	line      int
	depth     int
	checkedAt int // line of the last cancellation check
}

func (p *tomlParser) eof() bool { return p.i >= len(p.s) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *tomlParser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// endLine consumes optional spaces and a comment, then a newline or EOF.
func (p *tomlParser) endLine() error {
	p.skipSpace()
	if p.peek() == '#' {
		for !p.eof() && p.s[p.i] != '\n' {
			p.i++
		}
	}
	switch {
	case p.eof():
		return nil
	case p.s[p.i] == '\n':
		p.i++
		p.line++
		return nil
	case strings.HasPrefix(p.s[p.i:], "\r\n"):
		p.i += 2
		p.line++
		return nil
	}
	return fmt.Errorf("unexpected %q after value", p.s[p.i])
}

// skipBlank skips spaces, comments and newlines inside arrays.
func (p *tomlParser) skipBlank() {
	for !p.eof() {
		switch c := p.s[p.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '\n':
			p.i++
			p.line++
		case c == '#':
			for !p.eof() && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *tomlParser) document(root tomlTable) error {
	current := root
	defined := map[string]bool{}
	for {
		if p.line-p.checkedAt >= cancelCheckLines {
			p.checkedAt = p.line
			if err := p.ctx.Err(); err != nil {
				return err
			}
		}
		p.skipSpace()
		if p.eof() {
			return nil
		}
		switch p.peek() {
		case '\n', '\r', '#':
			if err := p.endLine(); err != nil {
				return err
			}
		case '[':
			array := strings.HasPrefix(p.s[p.i:], "[[")
			p.i++
			if array {
				p.i++
			}
			p.skipSpace()
			keys, err := p.key()
			if err != nil {
				return err
			}
			p.skipSpace()
			closing := "]"
			if array {
				closing = "]]"
			}
			if !strings.HasPrefix(p.s[p.i:], closing) {
				return fmt.Errorf("unterminated table header")
			}
			p.i += len(closing)
			if current, err = openTable(root, keys, array, defined); err != nil {
				return err
			}
			if err := p.endLine(); err != nil {
				return err
			}
		default:
			if err := p.keyValue(current); err != nil {
				return err
			}
			if err := p.endLine(); err != nil {
				return err
			}
		}
	}
}

// openTable returns the table a [header] or [[header]] selects, creating it.
// defined records the [header] tables already opened, keyed by tablePath:
// each element of an array of tables gets its own path, so subtables such as
// [package.dependencies] restart for every [[package]] without a cleanup pass.
func openTable(root tomlTable, keys []string, array bool, defined map[string]bool) (tomlTable, error) {
	t := root
	var path strings.Builder
	for _, k := range keys[:len(keys)-1] {
		next, err := descend(t, k)
		if err != nil {
			return nil, err
		}
		writeTablePath(&path, t, k)
		t = next
	}
	last := keys[len(keys)-1]
	if array {
		existing, ok := t[last]
		list, isList := existing.([]any)
		if ok && !isList {
			return nil, fmt.Errorf("%q is not an array of tables", strings.Join(keys, "."))
		}
		table := tomlTable{}
		t[last] = append(list, table)
		return table, nil
	}
	path.WriteString(strconv.Quote(last))
	if defined[path.String()] {
		return nil, fmt.Errorf("table %q defined twice", strings.Join(keys, "."))
	}
	defined[path.String()] = true
	return descend(t, last)
}

// writeTablePath appends key k of t to a table path, naming the current
// element when t[k] is an array of tables.
func writeTablePath(b *strings.Builder, t tomlTable, k string) {
	b.WriteString(strconv.Quote(k))
	if list, ok := t[k].([]any); ok {
		b.WriteByte('[')
		b.WriteString(strconv.Itoa(len(list) - 1))
		b.WriteByte(']')
	}
	b.WriteByte('.')
}

// descend returns the subtable k of t, creating it; an array of tables
// yields its last element, as TOML specifies for headers.
func descend(t tomlTable, k string) (tomlTable, error) {
	switch v := t[k].(type) {
	case nil:
		next := tomlTable{}
		t[k] = next
		return next, nil
	case tomlTable:
		return v, nil
	case []any:
		if len(v) > 0 {
			if last, ok := v[len(v)-1].(tomlTable); ok {
				return last, nil
			}
		}
	}
	return nil, fmt.Errorf("key %q is not a table", k)
}

func (p *tomlParser) keyValue(t tomlTable) error {
	keys, err := p.key()
	if err != nil {
		return err
	}
	p.skipSpace()
	if p.peek() != '=' {
		return fmt.Errorf("expected '=' after key %q", strings.Join(keys, "."))
	}
	p.i++
	p.skipSpace()
	value, err := p.value()
	if err != nil {
		return err
	}
	for _, k := range keys[:len(keys)-1] {
		if t, err = descend(t, k); err != nil {
			return err
		}
	}
	last := keys[len(keys)-1]
	if _, ok := t[last]; ok {
		return fmt.Errorf("duplicate key %q", strings.Join(keys, "."))
	}
	t[last] = value
	return nil
}

func bareKeyChar(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// key reads a possibly dotted key.
func (p *tomlParser) key() ([]string, error) {
	var keys []string
	for {
		p.skipSpace()
		var k string
		switch c := p.peek(); {
		case c == '"':
			s, err := p.basicString()
			if err != nil {
				return nil, err
			}
			k = s
		case c == '\'':
			s, err := p.literalString()
			if err != nil {
				return nil, err
			}
			k = s
		case bareKeyChar(c):
			start := p.i
			for !p.eof() && bareKeyChar(p.s[p.i]) {
				p.i++
			}
			k = p.s[start:p.i]
		default:
			return nil, fmt.Errorf("invalid key")
		}
		keys = append(keys, k)
		p.skipSpace()
		if p.peek() != '.' {
			return keys, nil
		}
		p.i++
	}
}

func (p *tomlParser) value() (any, error) {
	rest := p.s[p.i:]
	switch {
	case strings.HasPrefix(rest, `"""`):
		return p.multilineString(`"""`, true)
	case strings.HasPrefix(rest, `'''`):
		return p.multilineString(`'''`, false)
	case strings.HasPrefix(rest, `"`):
		return p.basicString()
	case strings.HasPrefix(rest, `'`):
		return p.literalString()
	case strings.HasPrefix(rest, "["):
		return p.array()
	case strings.HasPrefix(rest, "{"):
		return p.inlineTable()
	}
	start := p.i
	for !p.eof() && (bareKeyChar(p.s[p.i]) || strings.IndexByte("+.:", p.s[p.i]) >= 0) {
		p.i++
	}
	switch word := p.s[start:p.i]; word {
	case "":
		return nil, fmt.Errorf("unsupported value")
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return tomlScalar(word), nil
	}
}

func (p *tomlParser) nest() error {
	p.depth++
	if p.depth > maxTOMLDepth {
		return fmt.Errorf("nesting deeper than %d levels", maxTOMLDepth)
	}
	return nil
}

func (p *tomlParser) array() ([]any, error) {
	if err := p.nest(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.i++ // [
	list := []any{}
	for {
		p.skipBlank()
		if p.peek() == ']' {
			p.i++
			return list, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		list = append(list, v)
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.i++
		case ']':
			p.i++
			return list, nil
		default:
			return nil, fmt.Errorf("expected ',' or ']' in array")
		}
	}
}

func (p *tomlParser) inlineTable() (tomlTable, error) {
	if err := p.nest(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.i++ // {
	t := tomlTable{}
	p.skipSpace()
	if p.peek() == '}' {
		p.i++
		return t, nil
	}
	for {
		if err := p.keyValue(t); err != nil {
			return nil, err
		}
		p.skipSpace()
		switch p.peek() {
		case ',':
			p.i++
		case '}':
			p.i++
			return t, nil
		default:
			return nil, fmt.Errorf("expected ',' or '}' in inline table")
		}
	}
}

func (p *tomlParser) literalString() (string, error) {
	p.i++ // '
	end := strings.IndexAny(p.s[p.i:], "'\n")
	if end < 0 || p.s[p.i+end] != '\'' {
		return "", fmt.Errorf("unterminated string")
	}
	s := p.s[p.i : p.i+end]
	p.i += end + 1
	return s, nil
}

func (p *tomlParser) basicString() (string, error) {
	p.i++ // "
	var b strings.Builder
	for {
		if p.eof() || p.s[p.i] == '\n' {
			return "", fmt.Errorf("unterminated string")
		}
		c := p.s[p.i]
		if c == '"' {
			p.i++
			return b.String(), nil
		}
		if c == '\\' {
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		}
		b.WriteByte(c)
		p.i++
	}
}

// escape decodes the escape sequence at p.i into b.
func (p *tomlParser) escape(b *strings.Builder) error {
	p.i++ // backslash
	if p.eof() {
		return fmt.Errorf("unterminated escape")
	}
	c := p.s[p.i]
	p.i++
	simple := map[byte]byte{'b': '\b', 't': '\t', 'n': '\n', 'f': '\f', 'r': '\r', '"': '"', '\\': '\\'}
	if r, ok := simple[c]; ok {
		b.WriteByte(r)
		return nil
	}
	size := map[byte]int{'u': 4, 'U': 8}[c]
	if size == 0 || p.i+size > len(p.s) {
		return fmt.Errorf("invalid escape \\%c", c)
	}
	code, err := strconv.ParseUint(p.s[p.i:p.i+size], 16, 32)
	if err != nil || !utf8.ValidRune(rune(code)) {
		return fmt.Errorf("invalid unicode escape")
	}
	p.i += size
	b.WriteRune(rune(code))
	return nil
}

func (p *tomlParser) multilineString(delim string, escapes bool) (string, error) {
	p.i += 3
	// A newline right after the opening delimiter is trimmed.
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
		p.line++
	} else if p.peek() == '\n' {
		p.i++
		p.line++
	}
	var b strings.Builder
	for {
		if p.eof() {
			return "", fmt.Errorf("unterminated multi-line string")
		}
		if strings.HasPrefix(p.s[p.i:], delim) {
			// Up to two quotes may sit right before the closing delimiter.
			n := 3
			for n < 5 && p.i+n < len(p.s) && p.s[p.i+n] == delim[0] {
				n++
			}
			b.WriteString(p.s[p.i : p.i+n-3])
			p.i += n
			return b.String(), nil
		}
		c := p.s[p.i]
		if c == '\n' {
			p.line++
		}
		if escapes && c == '\\' {
			// A line-ending backslash trims the newline and following whitespace.
			j := p.i + 1
			for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t' || p.s[j] == '\r') {
				j++
			}
			if j < len(p.s) && p.s[j] == '\n' {
				p.i = j
				p.skipBlankNoComment()
				continue
			}
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		}
		b.WriteByte(c)
		p.i++
	}
}

// skipBlankNoComment skips whitespace and newlines inside a multi-line string.
func (p *tomlParser) skipBlankNoComment() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\r':
			p.i++
		case '\n':
			p.i++
			p.line++
		default:
			return
		}
	}
}

// tomlString returns t[key] when it is a string.
func tomlString(t tomlTable, key string) (string, bool) {
	s, ok := t[key].(string)
	return s, ok
}

// tomlSubtable returns t[key] when it is a table.
func tomlSubtable(t tomlTable, key string) (tomlTable, bool) {
	sub, ok := t[key].(tomlTable)
	return sub, ok
}
