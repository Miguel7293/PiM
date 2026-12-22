// Command gen writes the third-party notices embedded in the PiM binary.
//
//	go run ./internal/notices/gen          write them
//	go run ./internal/notices/gen -check   fail if they are out of date
//
// It needs npm ci in web, and the network if a Go module of another platform is
// not in the module cache.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const outDir = "internal/notices"

// inputs records what the notices were generated from. A test compares it with
// the repository, without the network or node_modules.
type inputs struct {
	Toolchain string            `json:"toolchain"`
	Targets   []string          `json:"targets"`
	Required  map[string]string `json:"go_mod"`
	Linked    map[string]string `json:"linked_modules"`
	NPM       map[string]string `json:"npm"`
	Data      map[string]string `json:"data"`
	SHA256    string            `json:"notices_sha256"`
}

func main() {
	check := flag.Bool("check", false, "fail if the notices are out of date instead of writing them")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		return fmt.Errorf("find the repository: %w", err)
	}
	root := strings.TrimSpace(string(out))
	text, in, err := generate(root)
	if err != nil {
		return err
	}
	record, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return fmt.Errorf("encode inputs: %w", err)
	}
	for name, data := range map[string][]byte{
		"THIRD_PARTY_NOTICES.txt": []byte(text),
		"inputs.json":             append(record, '\n'),
	} {
		file := filepath.Join(root, filepath.FromSlash(outDir), name)
		if check {
			current, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			if !bytes.Equal(current, data) {
				return fmt.Errorf("%s is out of date: run go generate ./%s", name, outDir)
			}
			continue
		}
		if err := os.WriteFile(file, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func generate(root string) (string, inputs, error) {
	in, err := readInputs(root)
	if err != nil {
		return "", in, err
	}
	if runtime.Version() != in.Toolchain {
		return "", in, fmt.Errorf("running with %s, but go.mod builds with %s", runtime.Version(), in.Toolchain)
	}
	components, linked, err := goComponents(root, in.Targets, "./cmd/pim")
	if err != nil {
		return "", in, err
	}
	in.Linked = linked
	lock, err := readLock(root)
	if err != nil {
		return "", in, err
	}
	web, err := npmComponents(root, lock)
	if err != nil {
		return "", in, err
	}
	data, err := dataComponents(in.Data)
	if err != nil {
		return "", in, err
	}
	text := render(append(append(components, web...), data...))
	in.SHA256 = digest(text)
	return text, in, nil
}

// readInputs reads everything that can be known without running a build. It
// leaves Linked and SHA256 empty.
func readInputs(root string) (inputs, error) {
	var in inputs
	var err error
	if in.Toolchain, in.Required, err = readGoMod(root); err != nil {
		return in, err
	}
	if in.Targets, err = readTargets(root); err != nil {
		return in, err
	}
	lock, err := readLock(root)
	if err != nil {
		return in, err
	}
	if in.NPM, err = lock.runtimePackages(); err != nil {
		return in, err
	}
	in.Data, err = readDataVersions(root)
	return in, err
}

func readGoMod(root string) (toolchain string, required map[string]string, err error) {
	// Reading the file here, and not only in the go command, makes the test
	// cache notice when it changes.
	if _, err := os.ReadFile(filepath.Join(root, "go.mod")); err != nil {
		return "", nil, err
	}
	cmd := exec.Command("go", "mod", "edit", "-json")
	cmd.Dir = root
	// Otherwise a new toolchain line would make this command download it.
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	out, err := cmd.Output()
	if err != nil {
		return "", nil, fmt.Errorf("read go.mod: %w", err)
	}
	type module struct{ Path, Version string }
	var mod struct {
		Go, Toolchain string
		Require       []module
		Replace       []struct{ Old, New module }
	}
	if err := json.Unmarshal(out, &mod); err != nil {
		return "", nil, fmt.Errorf("read go.mod: %w", err)
	}
	required = map[string]string{}
	for _, m := range mod.Require {
		required[m.Path] = m.Version
	}
	for _, r := range mod.Replace {
		required[r.Old.Path] = strings.TrimSpace("=> " + r.New.Path + " " + r.New.Version)
	}
	if toolchain = mod.Toolchain; toolchain == "" {
		toolchain = "go" + mod.Go
	}
	return toolchain, required, nil
}

var targetLoop = regexp.MustCompile(`(?m)^for target in ([a-z0-9/ ]+); do$`)

// readTargets returns the released platforms, from the build script.
func readTargets(root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "scripts", "build.sh"))
	if err != nil {
		return nil, err
	}
	m := targetLoop.FindSubmatch(data)
	if m == nil {
		return nil, fmt.Errorf("scripts/build.sh: list of targets not found")
	}
	return strings.Fields(string(m[1])), nil
}

// catalogs are the data sets inside internal/methodology/data.json.
var catalogs = []struct{ name, source, text string }{
	{"CWE", "https://cwe.mitre.org", "cwe.txt"},
	{"CAPEC", "https://capec.mitre.org", "capec.txt"},
	{"ATT&CK Enterprise", "https://attack.mitre.org", "attack.txt"},
}

func readDataVersions(root string) (map[string]string, error) {
	var data struct {
		Sources []struct{ Name, Version string }
	}
	if err := readJSON(filepath.Join(root, "internal", "methodology", "data.json"), &data); err != nil {
		return nil, err
	}
	versions := map[string]string{}
	for _, s := range data.Sources {
		versions[s.Name] = s.Version
	}
	return versions, nil
}

func dataComponents(versions map[string]string) ([]component, error) {
	if len(versions) != len(catalogs) {
		return nil, fmt.Errorf("internal/methodology has %d sources, %d are known", len(versions), len(catalogs))
	}
	var components []component
	for _, catalog := range catalogs {
		version, ok := versions[catalog.name]
		if !ok {
			return nil, fmt.Errorf("internal/methodology has no source named %s", catalog.name)
		}
		c, err := curated(catalog.name+" (data)", version, catalog.source, catalog.text)
		if err != nil {
			return nil, err
		}
		c.note = "identifiers, names and relations, in internal/methodology/data.json"
		components = append(components, c)
	}
	return components, nil
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func readJSON(name string, v any) error {
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
