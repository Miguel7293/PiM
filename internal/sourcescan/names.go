package sourcescan

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// matcher counts names in a text. A name only counts as a whole word, where "-",
// "_" and "$" are part of the word: "lodash" is in "lodash/merge" and in
// "lodash.merge", but not in "lodash-es".
type matcher struct {
	names map[string]bool
	// byWord has the lengths of the names by their first word, with the "@" of a
	// scope. Many names may share a word, but few of them a length.
	byWord map[string][]int
}

func newMatcher(names []string) *matcher {
	m := &matcher{names: make(map[string]bool), byWord: make(map[string][]int)}
	for _, name := range names {
		word := name[:wordEnd([]byte(name), 0)]
		if word == "" || word == "@" || m.names[name] {
			continue
		}
		m.names[name] = true
		m.byWord[word] = append(m.byWord[word], len(name))
	}
	for word, lengths := range m.byWord {
		slices.Sort(lengths)
		m.byWord[word] = slices.Compact(lengths)
	}
	return m
}

func (m *matcher) has(name string) bool { return m != nil && m.names[name] }

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '$'
}

// wordEnd returns where the word that starts at i ends. It may start with "@".
func wordEnd(src []byte, i int) int {
	if i < len(src) && src[i] == '@' {
		i++
	}
	for i < len(src) && isWord(src[i]) {
		i++
	}
	return i
}

// count returns nothing useful if ctx is done before it ends.
func (m *matcher) count(ctx context.Context, src []byte) map[string]int {
	if m == nil || len(m.names) == 0 {
		return nil
	}
	var found map[string]int
	at := func(start, end int) {
		for _, length := range m.byWord[string(src[start:end])] {
			after := start + length
			if after > len(src) {
				break
			}
			if after < len(src) && isWord(src[after]) || !m.names[string(src[start:after])] {
				continue
			}
			name := string(src[start:after])
			if found == nil {
				found = make(map[string]int)
			}
			found[name]++
		}
	}
	for i, steps := 0, 0; i < len(src); steps++ {
		if steps%4096 == 0 && ctx.Err() != nil {
			return nil
		}
		if src[i] == '@' {
			at(i, wordEnd(src, i))
			i++
			continue
		}
		end := wordEnd(src, i)
		if end == i {
			i++
			continue
		}
		at(i, end)
		// In "\nlodash" the word starts after the escape sequence.
		if i > 0 && src[i-1] == '\\' && end > i+1 {
			at(i+1, end)
		}
		i = end
	}
	return found
}

// notLoaded are the fields of a package.json that never load a package: what is
// installed and what describes the project.
var notLoaded = []string{
	"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta",
	"bundledDependencies", "bundleDependencies", "overrides", "resolutions", "pnpm",
	"name", "version", "description", "keywords", "author", "contributors", "license", "homepage",
	"repository", "bugs", "funding", "engines", "packageManager",
}

// withoutDependencies returns a package.json without those fields. It reports
// false if it is not a JSON object.
func withoutDependencies(src []byte) ([]byte, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimPrefix(src, []byte("\ufeff")), &fields); err != nil {
		return nil, false
	}
	var out bytes.Buffer
	for key, value := range fields {
		if slices.Contains(notLoaded, key) {
			continue
		}
		out.WriteString(strings.ToValidUTF8(key, "") + " ")
		out.Write(value)
		out.WriteByte('\n')
	}
	return out.Bytes(), true
}
