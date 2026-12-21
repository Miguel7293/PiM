package recon

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// urlToken matches one whitespace-delimited token that holds a URL.
var urlToken = regexp.MustCompile(`\S*://\S*`)

// redactURLCredentials replaces the user information of every URL in s with
// "***", so tokens and passwords written into a manifest never reach node
// IDs, attributes or error messages. Text without credentials is returned
// unchanged.
func redactURLCredentials(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	return urlToken.ReplaceAllStringFunc(s, redactToken)
}

// redactToken redacts every URL of a token, including those nested in the
// path or query of another. Bytes outside the user information are copied
// as written: re-serializing with url.URL.String would change the escaping.
func redactToken(token string) string {
	last := strings.LastIndexByte(token, '@')
	var b strings.Builder
	pos := 0
	for {
		sep := strings.Index(token[pos:], "://")
		if sep < 0 || pos+sep > last {
			b.WriteString(token[pos:])
			return b.String()
		}
		sep += pos
		// The URL may follow other text, as in "name@https://host/x" or
		// "--editable=git+https://host/x", which would not parse as a URL.
		start := pos + schemeStart(token[pos:sep])
		host := sep + len("://")
		end := len(token)
		if i := strings.IndexAny(token[host:], "/?#"); i >= 0 {
			end = host + i
		}
		b.WriteString(token[pos:host])
		authority := token[host:end]
		at := strings.LastIndexByte(authority, '@')
		_, err := url.Parse(token[start:end])
		// "user:pass:" is what is left of a password holding "://".
		split := at < 0 && !strings.HasPrefix(authority, "[") && strings.Count(authority, ":") > 1
		if err != nil || split {
			// Typically the password holds a reserved character such as '@'
			// or '/': hiding everything up to the last '@' may over-redact
			// but never leaks part of the credential.
			b.WriteString("***")
			b.WriteString(token[last:])
			return b.String()
		}
		if at >= 0 {
			b.WriteString("***")
			authority = authority[at:]
		}
		b.WriteString(authority)
		pos = end
	}
}

// schemeStart returns where the URL scheme that ends s begins.
func schemeStart(s string) int {
	start := len(s)
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i] | 0x20 // ASCII lower case
		switch {
		case c >= 'a' && c <= 'z':
			start = i // a scheme starts with a letter
		case s[i] >= '0' && s[i] <= '9', s[i] == '+', s[i] == '-', s[i] == '.':
		default:
			return start
		}
	}
	return start
}

// redactProject removes URL credentials from everything addProject turns
// into node IDs and attributes, so no manifest reader can leak them by
// forgetting to redact. Parents refer to dependencies by the name@version
// the reader wrote, so p.parents is rewritten through a map from that key
// to the redacted one. Dependencies that differed only in their credentials
// become one, with the scopes and parents of all of them.
func redactProject(p *project) {
	p.name = redactURLCredentials(p.name)
	redactAttrs(p.attrs)
	for i := range p.entries {
		e := &p.entries[i]
		e.path = redactURLCredentials(e.path)
		e.source = redactURLCredentials(e.source)
	}

	type first struct {
		index int
		raw   string
	}
	kept := map[string]first{} // by redacted key
	clean := make(map[string]string, len(p.deps))
	deps := make([]dependency, 0, len(p.deps))
	for _, d := range p.deps {
		raw := d.name + "@" + d.version
		d.name = redactURLCredentials(d.name)
		d.version = redactURLCredentials(d.version)
		redactAttrs(d.attrs)
		key := d.name + "@" + d.version
		clean[raw] = key
		if f, ok := kept[key]; !ok {
			kept[key] = first{len(deps), raw}
		} else if f.raw != raw {
			mergeDependency(&deps[f.index], d)
			continue
		}
		deps = append(deps, d)
	}
	p.deps = deps

	if p.parents == nil {
		return
	}
	parents := make(map[string][]string, len(p.parents))
	seen := map[[2]string]bool{}
	for raw, key := range clean {
		list, ok := p.parents[raw]
		if !ok {
			list = []string{""}
		}
		for _, rawParent := range list {
			parent, ok := clean[rawParent]
			if !ok {
				// The component (""), or an unknown parent that addProject rejects.
				parent = redactURLCredentials(rawParent)
			}
			// Merged dependencies may have required each other.
			if (parent == key && rawParent != raw) || seen[[2]string{key, parent}] {
				continue
			}
			seen[[2]string{key, parent}] = true
			parents[key] = append(parents[key], parent)
		}
	}
	for _, list := range parents {
		sort.Strings(list)
	}
	p.parents = parents
}

// mergeDependency adds to d the scopes of other, the same dependency
// written with different credentials.
func mergeDependency(d *dependency, other dependency) {
	if d.attrs == nil {
		d.attrs = map[string]string{}
	}
	if _, ok := other.attrs["indirect"]; !ok {
		delete(d.attrs, "indirect")
	}
	for k, v := range other.attrs {
		if _, ok := d.attrs[k]; !ok && k != "indirect" {
			d.attrs[k] = v
		}
	}
	scopes := map[string]bool{}
	for _, s := range strings.Split(d.attrs["scope"]+","+other.attrs["scope"], ",") {
		if s != "" {
			scopes[s] = true
		}
	}
	var merged []string
	for _, s := range []string{"prod", "dev"} { // the order npm.go writes
		if scopes[s] {
			merged = append(merged, s)
			delete(scopes, s)
		}
	}
	var rest []string
	for s := range scopes {
		rest = append(rest, s)
	}
	sort.Strings(rest)
	if merged = append(merged, rest...); len(merged) > 0 {
		d.attrs["scope"] = strings.Join(merged, ",")
	}
}

func redactAttrs(attrs map[string]string) {
	for k, v := range attrs {
		attrs[k] = redactURLCredentials(v)
	}
}

// redactedError hides URL credentials in an error's text and still unwraps
// to it, so errors.Is keeps working for callers.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func redactError(err error) error {
	msg := err.Error()
	clean := redactURLCredentials(msg)
	if clean == msg {
		return err
	}
	return &redactedError{msg: clean, err: err}
}
