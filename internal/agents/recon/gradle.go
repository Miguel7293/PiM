package recon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
)

func init() {
	// A lockfile pins every resolved artifact, so it replaces a sibling pom.
	registerManifest(manifestKind{name: "gradle.lockfile", ecosystem: "maven", parse: scanGradleLockfile, supersedes: []string{"pom.xml"}})
}

// maxGradleScriptSize bounds the build and settings scripts read beside a lockfile.
const maxGradleScriptSize int64 = 1 << 20

var (
	gradleRootName   = regexp.MustCompile(`rootProject\.name\s*=\s*["']([^"'\r\n]+)["']`)
	gradleSpringBoot = regexp.MustCompile(`org\.springframework\.boot`)
	gradleWar        = regexp.MustCompile(`(?m)\bid\s*\(?\s*["']war["']|apply\s*\(?\s*plugin\s*[:=]\s*["']war["']|^\s*war\s*$`)
)

// scanGradleLockfile reads gradle.lockfile and, when present, the settings
// script for the project name and the build script for exposed services.
func scanGradleLockfile(_ context.Context, root *os.Root, data []byte) (project, error) {
	p, err := parseGradleLockfile(data)
	if err != nil {
		return p, err
	}
	if p.name, err = rootFolderName(root); err != nil {
		return p, err
	}
	for _, name := range []string{"settings.gradle", "settings.gradle.kts"} {
		script, ok, err := readGradleScript(root, name)
		if err != nil {
			return p, err
		}
		if m := gradleRootName.FindSubmatch(script); ok && m != nil {
			p.name = strings.TrimSpace(string(m[1]))
			break
		}
	}
	for _, name := range []string{"build.gradle", "build.gradle.kts"} {
		script, ok, err := readGradleScript(root, name)
		if err != nil {
			return p, err
		}
		if !ok {
			continue
		}
		if gradleSpringBoot.Match(script) {
			p.entries = append(p.entries, entrypoint{path: ".", source: "org.springframework.boot plugin"})
		}
		if gradleWar.Match(script) {
			p.entries = append(p.entries, entrypoint{path: ".", source: "war plugin"})
		}
	}
	return p, nil
}

func readGradleScript(root *os.Root, name string) ([]byte, bool, error) {
	data, err := readRootFile(root, name, maxGradleScriptSize, true)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read %q: %w", name, err)
	}
	return data, true, nil
}

// parseGradleLockfile reads lines of group:artifact:version=configurations.
// A dependency seen only in test configurations gets scope "test".
func parseGradleLockfile(data []byte) (project, error) {
	p := project{ecosystem: "maven", attrs: map[string]string{"lockfile": "gradle"}}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	line := 0
	seen := map[string]bool{}
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		coords, configs, ok := strings.Cut(text, "=")
		if !ok {
			return p, fmt.Errorf("gradle.lockfile line %d: missing '='", line)
		}
		if coords == "empty" {
			continue // configurations that resolved nothing
		}
		parts := strings.Split(coords, ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return p, fmt.Errorf("gradle.lockfile line %d: want group:artifact:version", line)
		}
		name, version := parts[0]+":"+parts[1], parts[2]
		if seen[name+"@"+version] {
			return p, fmt.Errorf("gradle.lockfile line %d: duplicate %s", line, coords)
		}
		seen[name+"@"+version] = true
		var configurations []string
		testOnly := true
		for _, c := range strings.Split(configs, ",") {
			if c = strings.TrimSpace(c); c == "" {
				continue
			}
			configurations = append(configurations, c)
			if !strings.HasPrefix(c, "test") {
				testOnly = false
			}
		}
		if len(configurations) == 0 {
			return p, fmt.Errorf("gradle.lockfile line %d: no configurations", line)
		}
		sort.Strings(configurations)
		scope := "prod"
		if testOnly {
			scope = "test"
		}
		p.deps = append(p.deps, dependency{name: name, version: version, attrs: map[string]string{
			"version_source": "lockfile", "configurations": strings.Join(configurations, ","), "scope": scope}})
	}
	if err := scanner.Err(); err != nil {
		return p, fmt.Errorf("read gradle.lockfile: %w", err)
	}
	return p, nil
}
