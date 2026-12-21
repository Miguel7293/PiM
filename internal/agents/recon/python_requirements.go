package recon

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
)

func scanRequirements(ctx context.Context, root *os.Root, data []byte) (project, error) {
	deps, err := parseRequirements(ctx, data)
	if err != nil {
		return project{}, err
	}
	return scanPythonLock(ctx, root, "", deps)
}

// requirementName matches a PEP 508 name at the start of a requirement.
var requirementName = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?`)

// eggName extracts the project name from a "#egg=name" URL fragment.
var eggName = regexp.MustCompile(`#egg=([A-Za-z0-9][A-Za-z0-9._-]*)`)

// comment matches a pip comment: "#" at the start or after whitespace, so
// URL fragments such as "#egg=" survive.
var requirementComment = regexp.MustCompile(`(^|\s)#.*$`)

// maxRequirementLine bounds a logical line, continuations included.
const maxRequirementLine = 64 << 10

// parseRequirements reads a pip requirements file. Only "name==version"
// pins a version; any other requirement is kept with its specifier (or "*")
// as the version so that osint reports it as unresolvable. Included files
// (-r) and constraints (-c) are recorded but never opened.
func parseRequirements(ctx context.Context, data []byte) ([]pythonDep, error) {
	text := strings.TrimPrefix(string(data), "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var deps []pythonDep
	lines := strings.Split(text, "\n")
	tooLong := func(number int) error {
		return fmt.Errorf("requirements.txt line %d: logical line longer than %d bytes", number, maxRequirementLine)
	}
	var parts []string
	for n := 0; n < len(lines); n++ {
		if n%cancelCheckLines == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		number := n + 1
		line := lines[n]
		// A trailing backslash continues the requirement on the next line.
		// Like pip, the pieces are joined without a separator, so a URL
		// split across lines stays one token; they are joined once, so long
		// chains stay linear.
		if strings.HasSuffix(line, `\`) && n+1 < len(lines) {
			parts = append(parts[:0], strings.TrimSuffix(line, `\`))
			size := len(parts[0])
			for strings.HasSuffix(line, `\`) && n+1 < len(lines) {
				n++
				if n%cancelCheckLines == 0 {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
				}
				line = lines[n]
				part := line
				if strings.HasSuffix(line, `\`) && n+1 < len(lines) {
					part = strings.TrimSuffix(line, `\`)
				}
				parts = append(parts, part)
				if size += len(part); size > maxRequirementLine {
					return nil, tooLong(number)
				}
			}
			line = strings.Join(parts, "")
		}
		if len(line) > maxRequirementLine {
			return nil, tooLong(number)
		}
		line = strings.TrimSpace(requirementComment.ReplaceAllString(line, ""))
		line = strings.TrimSpace(strings.TrimSuffix(line, `\`))
		if line == "" {
			continue
		}
		d, ok, err := parseRequirementLine(line)
		if err != nil {
			return nil, fmt.Errorf("requirements.txt line %d: %w", number, err)
		}
		if ok {
			d.attrs["line"] = fmt.Sprint(number)
			deps = append(deps, d)
		}
	}
	return deps, nil
}

// requirementOptions are pip options whose argument names a file or URL that
// recon records as an unresolvable requirement.
var requirementOptions = map[string]string{
	"-r": "include", "--requirement": "include",
	"-c": "constraint", "--constraint": "constraint",
	"-e": "editable", "--editable": "editable",
}

func parseRequirementLine(line string) (pythonDep, bool, error) {
	line = redactURLCredentials(line)
	unresolved := func(name, reason string) pythonDep {
		return pythonDep{name: name, version: unpinnedVersion, attrs: map[string]string{
			"version_source": "manifest", "declared": line, "unresolved": reason}}
	}
	if strings.HasPrefix(line, "-") {
		option, arg, _ := strings.Cut(line, " ")
		if o, a, ok := strings.Cut(option, "="); ok {
			option, arg = o, a
		}
		arg = strings.TrimSpace(arg)
		reason, known := requirementOptions[option]
		if !known {
			return pythonDep{}, false, nil // index, hash and install options
		}
		if arg == "" {
			return pythonDep{}, false, fmt.Errorf("option %s needs an argument", option)
		}
		target := strings.Fields(arg)[0]
		if m := eggName.FindStringSubmatch(target); reason == "editable" && m != nil {
			target = normalizePyPIName(m[1])
		}
		return unresolved(target, reason), true, nil
	}
	if strings.Contains(line, "://") || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/") {
		target := strings.Fields(line)[0]
		if m := eggName.FindStringSubmatch(target); m != nil {
			target = normalizePyPIName(m[1])
		}
		return unresolved(target, "url"), true, nil
	}
	raw := requirementName.FindString(line)
	if raw == "" {
		return pythonDep{}, false, fmt.Errorf("invalid requirement %q", line)
	}
	name := normalizePyPIName(raw)
	rest := strings.TrimSpace(line[len(raw):])
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return pythonDep{}, false, fmt.Errorf("unterminated extras in %q", line)
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	if strings.HasPrefix(rest, "@") {
		return unresolved(name, "url"), true, nil
	}
	// Environment markers and per-requirement options (--hash) do not
	// change the version.
	rest, _, _ = strings.Cut(rest, ";")
	if i := strings.Index(rest, " --"); i >= 0 {
		rest = rest[:i]
	} else if strings.HasPrefix(rest, "--") {
		rest = ""
	}
	spec := strings.TrimSpace(rest)
	if strings.HasPrefix(spec, "(") && strings.HasSuffix(spec, ")") {
		spec = strings.TrimSpace(spec[1 : len(spec)-1])
	}
	spec = strings.Join(strings.Fields(spec), "")
	if spec == "" {
		return unresolved(name, "no version"), true, nil
	}
	if strings.IndexAny(spec[:1], "=<>!~") < 0 {
		return pythonDep{}, false, fmt.Errorf("invalid version specifier in %q", line)
	}
	attrs := map[string]string{"version_source": "manifest", "declared": spec}
	if pinned, ok := strings.CutPrefix(spec, "=="); ok && !strings.ContainsAny(pinned, ",=<>!~*") && pinned != "" {
		return pythonDep{name: name, version: pinned, attrs: attrs}, true, nil
	}
	attrs["unresolved"] = "range"
	return pythonDep{name: name, version: spec, attrs: attrs}, true, nil
}
