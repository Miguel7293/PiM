package recon

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

func init() {
	registerManifest(manifestKind{name: "pom.xml", ecosystem: "maven", parse: scanPOM, limit: maxPOMSize})
}

const (
	maxPOMSize  = 2 << 20
	maxPOMDepth = 64
	// maxPropertyRounds bounds nested ${...} expansion, which also stops cycles.
	maxPropertyRounds = 16
	maxPropertyLength = 1024
)

// managedOutsidePOM marks a dependency whose version comes from something
// this parser deliberately does not read: a remote <parent>, an imported BOM
// or a property defined outside the pom. Resolving those needs the network or
// the local Maven repository, so the dependency is kept with its declared
// version and the osint agent reports it as a gap instead of guessing.
const managedOutsidePOM = "version managed outside this pom"

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
}

type pomProperty struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomCoordinates struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomProject struct {
	XMLName    xml.Name       `xml:"project"`
	GroupID    string         `xml:"groupId"`
	ArtifactID string         `xml:"artifactId"`
	Version    string         `xml:"version"`
	Packaging  string         `xml:"packaging"`
	Parent     pomCoordinates `xml:"parent"`
	Properties struct {
		Entries []pomProperty `xml:",any"`
	} `xml:"properties"`
	Managed      []pomDependency  `xml:"dependencyManagement>dependencies>dependency"`
	Dependencies []pomDependency  `xml:"dependencies>dependency"`
	Plugins      []pomCoordinates `xml:"build>plugins>plugin"`
}

func scanPOM(_ context.Context, _ *os.Root, data []byte) (project, error) {
	return parsePOM(data)
}

// checkPOMSafety rejects inputs that could make XML processing expensive or
// surprising. encoding/xml never expands external entities, but entity
// declarations have no place in a pom, so they are refused outright.
func checkPOMSafety(data []byte) error {
	if len(data) > maxPOMSize {
		return fmt.Errorf("pom.xml exceeds the %d-byte limit", maxPOMSize)
	}
	d := newPOMDecoder(data)
	depth := 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("parse pom.xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxPOMDepth {
				return fmt.Errorf("pom.xml nests elements deeper than %d levels", maxPOMDepth)
			}
		case xml.EndElement:
			depth--
		case xml.Directive:
			upper := bytes.ToUpper(t)
			if bytes.HasPrefix(upper, []byte("DOCTYPE")) && bytes.Contains(upper, []byte("<!ENTITY")) {
				return errors.New("pom.xml declares entities in its DOCTYPE, which is not allowed")
			}
		}
	}
}

func newPOMDecoder(data []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	d.CharsetReader = pomCharsetReader
	return d
}

// pomCharsetReader supports the single-byte encodings poms declare besides
// UTF-8; ISO-8859-1 maps each byte to the code point of the same value.
func pomCharsetReader(label string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "iso-8859-1", "latin1", "latin-1", "us-ascii", "ascii":
	default:
		return nil, fmt.Errorf("unsupported pom.xml encoding %q", label)
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxPOMSize+1))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(raw))
	for _, b := range raw {
		out = utf8.AppendRune(out, rune(b))
	}
	return bytes.NewReader(out), nil
}

func parsePOM(data []byte) (project, error) {
	p := project{ecosystem: "maven", attrs: map[string]string{}}
	if err := checkPOMSafety(data); err != nil {
		return p, err
	}
	var pom pomProject
	if err := newPOMDecoder(data).Decode(&pom); err != nil {
		return p, fmt.Errorf("parse pom.xml: %w", err)
	}
	props := newPOMProperties(pom)
	group := props.expandOrRaw(firstNonEmpty(pom.GroupID, pom.Parent.GroupID))
	artifact := props.expandOrRaw(pom.ArtifactID)
	if group == "" || artifact == "" {
		return p, errors.New("pom.xml: missing groupId or artifactId")
	}
	p.name = group + ":" + artifact
	if version := props.expandOrRaw(firstNonEmpty(pom.Version, pom.Parent.Version)); version != "" {
		p.attrs["version"] = version
	}
	if pom.Parent.ArtifactID != "" {
		p.attrs["parent"] = strings.TrimSpace(pom.Parent.GroupID) + ":" + strings.TrimSpace(pom.Parent.ArtifactID) + ":" + strings.TrimSpace(pom.Parent.Version)
		p.attrs["parent_note"] = "parent pom not resolved: " + managedOutsidePOM
	}

	type managedEntry struct{ version, scope string }
	managed := map[string]managedEntry{}
	var boms []string
	for i, m := range pom.Managed {
		name, err := pomName(props, m, i, "dependencyManagement")
		if err != nil {
			return p, err
		}
		if strings.TrimSpace(m.Scope) == "import" {
			boms = append(boms, name+":"+strings.TrimSpace(m.Version))
			continue
		}
		managed[name] = managedEntry{strings.TrimSpace(m.Version), strings.TrimSpace(m.Scope)}
	}
	if len(boms) > 0 {
		sort.Strings(boms)
		p.attrs["imported_boms"] = strings.Join(boms, "; ")
	}

	index := map[string]int{}
	for i, d := range pom.Dependencies {
		name, err := pomName(props, d, i, "dependencies")
		if err != nil {
			return p, err
		}
		attrs := map[string]string{"version_source": "manifest"}
		declared := strings.TrimSpace(d.Version)
		scope := strings.TrimSpace(d.Scope)
		if m, ok := managed[name]; ok {
			if declared == "" {
				declared = m.version
				attrs["version_source"] = "dependencyManagement"
			}
			if scope == "" {
				scope = m.scope
			}
		}
		version := declared
		switch {
		case declared == "":
			attrs["version_gap"] = managedOutsidePOM
		case strings.Contains(declared, "${"):
			attrs["declared"] = declared
			if resolved, ok := props.expand(declared); ok {
				version = resolved
			} else {
				attrs["version_gap"] = managedOutsidePOM
			}
		}
		if strings.ContainsAny(version, "[]()") {
			attrs["version_gap"] = "version is a range, not an exact version"
		}
		if scope == "" {
			scope = "compile"
		}
		attrs["maven_scope"] = scope
		// Test dependencies never ship; the scope lets later agents discount them.
		attrs["scope"] = "prod"
		if scope == "test" {
			attrs["scope"] = "test"
		}
		key := name + "@" + version
		if at, ok := index[key]; ok {
			// The same coordinates can appear twice (e.g. with a classifier).
			if attrs["scope"] == "prod" {
				p.deps[at].attrs["scope"] = "prod"
			}
			continue
		}
		index[key] = len(p.deps)
		p.deps = append(p.deps, dependency{name: name, version: version, attrs: attrs})
	}

	for _, plugin := range pom.Plugins {
		if strings.TrimSpace(plugin.ArtifactID) == "spring-boot-maven-plugin" {
			p.entries = append(p.entries, entrypoint{path: ".", source: "spring-boot-maven-plugin"})
			break
		}
	}
	if strings.EqualFold(props.expandOrRaw(pom.Packaging), "war") {
		p.entries = append(p.entries, entrypoint{path: ".", source: "packaging=war"})
	}
	return p, nil
}

func pomName(props pomProperties, d pomDependency, i int, section string) (string, error) {
	group, artifact := props.expandOrRaw(d.GroupID), props.expandOrRaw(d.ArtifactID)
	if group == "" || artifact == "" {
		return "", fmt.Errorf("pom.xml: %s entry %d is missing groupId or artifactId", section, i+1)
	}
	// OSV names Maven packages groupId:artifactId.
	return group + ":" + artifact, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// pomProperties resolves ${name} references against the pom's own
// <properties> and the project/parent coordinates; nothing else is known.
type pomProperties map[string]string

func newPOMProperties(pom pomProject) pomProperties {
	props := pomProperties{}
	for _, e := range pom.Properties.Entries {
		props[e.XMLName.Local] = strings.TrimSpace(e.Value)
	}
	builtins := map[string]string{
		"version":    firstNonEmpty(pom.Version, pom.Parent.Version),
		"groupId":    firstNonEmpty(pom.GroupID, pom.Parent.GroupID),
		"artifactId": strings.TrimSpace(pom.ArtifactID),
	}
	for key, value := range builtins {
		if value == "" {
			continue
		}
		props["project."+key] = value
		props["pom."+key] = value
		if key == "version" {
			props[key] = value
		}
	}
	for key, value := range map[string]string{"version": pom.Parent.Version, "groupId": pom.Parent.GroupID, "artifactId": pom.Parent.ArtifactID} {
		if value = strings.TrimSpace(value); value != "" {
			props["project.parent."+key] = value
			props["parent."+key] = value
		}
	}
	return props
}

// expand replaces every ${name} in s, reporting false when a name is unknown,
// expansion does not settle (a cycle) or the result grows too long.
func (props pomProperties) expand(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for round := 0; round < maxPropertyRounds; round++ {
		start := strings.Index(s, "${")
		if start < 0 {
			return s, true
		}
		var b strings.Builder
		rest := s
		for {
			start = strings.Index(rest, "${")
			if start < 0 {
				b.WriteString(rest)
				break
			}
			end := strings.IndexByte(rest[start:], '}')
			if end < 0 {
				return s, false
			}
			value, ok := props[rest[start+2:start+end]]
			if !ok {
				return s, false
			}
			b.WriteString(rest[:start])
			b.WriteString(value)
			if b.Len() > maxPropertyLength {
				return s, false
			}
			rest = rest[start+end+1:]
		}
		s = b.String()
	}
	return s, !strings.Contains(s, "${")
}

// expandOrRaw expands s and falls back to the trimmed input.
func (props pomProperties) expandOrRaw(s string) string {
	if v, ok := props.expand(s); ok {
		return v
	}
	return strings.TrimSpace(s)
}
