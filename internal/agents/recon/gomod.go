package recon

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func init() {
	registerManifest(manifestKind{name: "go.mod", ecosystem: "go", parse: scanGoModule})
}

// scanGoModule parses go.mod and adds the main packages under dir as entrypoints.
func scanGoModule(ctx context.Context, dir string, data []byte) (project, error) {
	p, err := parseGo(data)
	if err != nil {
		return p, err
	}
	paths, err := goEntrypoints(ctx, dir)
	for _, entry := range paths {
		p.entries = append(p.entries, entrypoint{path: entry})
	}
	return p, err
}

var goVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?(?:(rc|beta)([1-9][0-9]*))?$`)

// normalizeGoVersion maps Go release candidates and betas to semver prereleases.
func normalizeGoVersion(version string) (string, bool) {
	version = strings.TrimPrefix(version, "go")
	m := goVersionPattern.FindStringSubmatch(version)
	if m == nil {
		return "", false
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	version = m[1] + "." + m[2] + "." + patch
	if m[4] != "" {
		version += "-" + m[4] + "." + m[5]
	}
	return version, true
}

// modTokens recognizes quoted paths and comments without interpreting URLs as comments.
func modTokens(line string) ([]string, string, error) {
	var tokens []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		if strings.HasPrefix(line, "//") {
			return tokens, strings.TrimSpace(line[2:]), nil
		}
		if line[0] == '"' || line[0] == '`' {
			quote := line[0]
			end := 1
			for ; end < len(line); end++ {
				if quote == '"' && line[end] == '\\' {
					end++
					continue
				}
				if line[end] == quote {
					break
				}
			}
			if end >= len(line) {
				return nil, "", fmt.Errorf("unterminated quoted string")
			}
			value, err := strconv.Unquote(line[:end+1])
			if err != nil {
				return nil, "", err
			}
			tokens = append(tokens, value)
			line = line[end+1:]
		} else {
			end := strings.IndexAny(line, " \t\r")
			if end < 0 {
				end = len(line)
			}
			tokens = append(tokens, line[:end])
			line = line[end:]
		}
	}
	return tokens, "", nil
}

func parseGo(data []byte) (project, error) {
	p := project{ecosystem: "go", attrs: map[string]string{}}
	type replacement struct{ name, version, to, toVersion string }
	var replacements []replacement
	var ignored []string
	var goDirective, toolchain string
	block := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	line := 0
	seen := map[string]bool{}
	for scanner.Scan() {
		line++
		fields, comment, err := modTokens(scanner.Text())
		if err != nil {
			return p, fmt.Errorf("line %d: %w", line, err)
		}
		if len(fields) == 0 {
			continue
		}
		fail := func() (project, error) { return p, fmt.Errorf("invalid go.mod directive on line %d", line) }
		if fields[0] == ")" {
			if block == "" || len(fields) != 1 {
				return fail()
			}
			block = ""
			continue
		}
		directive := block
		if directive == "" {
			directive = fields[0]
			fields = fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				switch directive {
				case "require", "replace", "exclude", "retract", "tool":
					block = directive
					continue
				default:
					return fail()
				}
			}
		}
		switch directive {
		case "module":
			if len(fields) != 1 || fields[0] == "" || p.name != "" {
				return fail()
			}
			p.name = fields[0]
		case "require":
			if len(fields) != 2 || fields[0] == "" || !strings.HasPrefix(fields[1], "v") || seen[fields[0]] {
				return fail()
			}
			seen[fields[0]] = true
			// go.mod requirements are exact module versions (MVS), not ranges.
			attrs := map[string]string{"version_source": "manifest"}
			if words := strings.Fields(comment); len(words) > 0 && words[0] == "indirect" {
				attrs["indirect"] = "true"
			}
			p.deps = append(p.deps, dependency{fields[0], fields[1], attrs})
		case "replace":
			arrow := -1
			for i, s := range fields {
				if s == "=>" {
					if arrow >= 0 {
						return fail()
					}
					arrow = i
				}
			}
			if (arrow != 1 && arrow != 2) || len(fields)-arrow < 2 || len(fields)-arrow > 3 {
				return fail()
			}
			r := replacement{name: fields[0], to: fields[arrow+1]}
			if arrow == 2 {
				r.version = fields[1]
			}
			if len(fields)-arrow == 3 {
				r.toVersion = fields[arrow+2]
				if !strings.HasPrefix(r.toVersion, "v") {
					return fail()
				}
			}
			if r.toVersion == "" {
				ignored = append(ignored, strings.Join(fields, " "))
			} else {
				replacements = append(replacements, r)
			}
		case "go", "toolchain":
			if len(fields) != 1 {
				return fail()
			}
			if directive == "go" {
				goDirective = fields[0]
			} else {
				toolchain = fields[0]
			}
		case "exclude":
			if len(fields) != 2 {
				return fail()
			}
		case "retract", "tool", "godebug":
			if len(fields) == 0 {
				return fail()
			}
		default:
			return fail()
		}
	}
	if err := scanner.Err(); err != nil {
		return p, fmt.Errorf("read go.mod: %w", err)
	}
	if block != "" {
		return p, fmt.Errorf("unterminated %s block", block)
	}
	if p.name == "" {
		return p, fmt.Errorf("go.mod: missing module directive")
	}
	declared, source := goDirective, "go_directive"
	if toolchain != "" {
		declared, source = toolchain, "toolchain"
	}
	if declared != "" && (source != "toolchain" || strings.HasPrefix(declared, "go")) {
		if version, ok := normalizeGoVersion(declared); ok {
			attrs := map[string]string{"version_source": source}
			if source == "toolchain" {
				attrs["declared"] = declared
			} else {
				attrs["note"] = "minimum declared Go version, not necessarily the version used to compile"
			}
			p.deps = append(p.deps, dependency{"stdlib", version, attrs})
		}
	}
	for i := range p.deps {
		d := &p.deps[i]
		var selected *replacement
		for j := range replacements {
			r := &replacements[j]
			if r.name == d.name && (r.version == "" || r.version == d.version) {
				if selected == nil || r.version != "" {
					selected = r
				}
			}
		}
		if selected != nil {
			d.attrs["replaces"] = d.name + "@" + d.version
			d.name = selected.to
			d.version = selected.toVersion
		}
	}
	// The graph is the scan report; unsupported local replacements remain visible here.
	if len(ignored) > 0 {
		sort.Strings(ignored)
		p.attrs["ignored_replacements"] = strings.Join(ignored, "; ")
	}
	return p, nil
}

func goEntrypoints(ctx context.Context, root string) ([]string, error) {
	directory, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open Go source root: %w", err)
	}
	defer directory.Close()
	entries := map[string]bool{}
	err = fs.WalkDir(directory.FS(), ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && (d.Name() == "vendor" || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, err := readRootFile(directory, path, 64<<10, false)
		if err != nil {
			return fmt.Errorf("read Go source %q: %w", path, err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.PackageClauseOnly)
		if err != nil {
			return fmt.Errorf("parse Go package %q: %w", path, err)
		}
		if file.Name.Name == "main" {
			entries[filepath.ToSlash(filepath.Dir(path))] = true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find Go entrypoints: %w", err)
	}
	result := make([]string, 0, len(entries))
	for entry := range entries {
		result = append(result, entry)
	}
	sort.Strings(result)
	return result, nil
}
