package main

import (
	"encoding/json"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const goldenDir = "testdata/golden"

func generate(t *testing.T) map[string][]byte {
	t.Helper()
	fh, err := os.Open("testdata/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	sums, err := parseSums(fh)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newRelease("v1.0.0", defaultRepo, sums)
	if err != nil {
		t.Fatal(err)
	}
	files, err := render(r)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestGolden(t *testing.T) {
	files := generate(t)
	if *update {
		if err := os.RemoveAll(goldenDir); err != nil {
			t.Fatal(err)
		}
		if err := write(goldenDir, files); err != nil {
			t.Fatal(err)
		}
	}
	golden := map[string][]byte{}
	err := filepath.WalkDir(goldenDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(goldenDir, path)
		if err != nil {
			return err
		}
		golden[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range golden {
		got, ok := files[path]
		if !ok {
			t.Errorf("%s: in goldens but not generated", path)
			continue
		}
		if string(got) != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("%s differs from golden (run go test ./packaging/gen -update)\n--- got\n%s", path, got)
		}
	}
	for path := range files {
		if _, ok := golden[path]; !ok {
			t.Errorf("%s: generated but has no golden", path)
		}
	}
}

func TestScoopIsValidJSON(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(generate(t)["scoop/pim.json"], &m); err != nil {
		t.Fatalf("scoop manifest is not JSON: %v", err)
	}
	for _, key := range []string{"version", "description", "homepage", "license", "url", "hash", "bin", "checkver", "autoupdate"} {
		if _, ok := m[key]; !ok {
			t.Errorf("scoop manifest has no %q", key)
		}
	}
	if m["hash"] != "c47ad091888d9c2ab7fd63045d929df730688d454bcb4ed34dd0b179de9e2c68" {
		t.Errorf("hash = %v, want the one of pim-windows-amd64.exe", m["hash"])
	}
}

// topLevelKeys returns the keys of a flat YAML mapping, enough for the
// manifests this package writes.
func topLevelKeys(data []byte) map[string]string {
	keys := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || line[0] == ' ' || line[0] == '-' || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			keys[k] = strings.TrimSpace(v)
		}
	}
	return keys
}

func TestWingetRequiredKeys(t *testing.T) {
	files := generate(t)
	dir := "winget/manifests/m/Miguel7293/PiM/1.0.0/Miguel7293.PiM"
	common := []string{"PackageIdentifier", "PackageVersion", "ManifestType", "ManifestVersion"}
	cases := map[string]struct {
		typ  string
		keys []string
	}{
		dir + ".yaml":              {"version", []string{"DefaultLocale"}},
		dir + ".installer.yaml":    {"installer", []string{"InstallerType", "Commands", "Installers"}},
		dir + ".locale.en-US.yaml": {"defaultLocale", []string{"PackageLocale", "Publisher", "PackageName", "License", "ShortDescription"}},
		dir + ".locale.es-ES.yaml": {"locale", []string{"PackageLocale"}},
	}
	for path, c := range cases {
		data, ok := files[path]
		if !ok {
			t.Errorf("%s not generated", path)
			continue
		}
		keys := topLevelKeys(data)
		for _, k := range append(common, c.keys...) {
			if _, ok := keys[k]; !ok {
				t.Errorf("%s: missing %s", path, k)
			}
		}
		if keys["ManifestType"] != c.typ {
			t.Errorf("%s: ManifestType = %q, want %q", path, keys["ManifestType"], c.typ)
		}
		if keys["PackageVersion"] != "1.0.0" || keys["PackageIdentifier"] != "Miguel7293.PiM" {
			t.Errorf("%s: wrong identity %q %q", path, keys["PackageIdentifier"], keys["PackageVersion"])
		}
	}
	inst := string(files[dir+".installer.yaml"])
	for _, want := range []string{"InstallerType: portable", "- pim\n", "InstallerSha256: C47AD091888D9C2AB7FD63045D929DF730688D454BCB4ED34DD0B179DE9E2C68"} {
		if !strings.Contains(inst, want) {
			t.Errorf("installer manifest lacks %q", want)
		}
	}
}

func TestParseSums(t *testing.T) {
	const h = "c47ad091888d9c2ab7fd63045d929df730688d454bcb4ed34dd0b179de9e2c68"
	sums, err := parseSums(strings.NewReader(strings.ToUpper(h) + " *pim.exe\r\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if sums["pim.exe"] != h {
		t.Errorf("sums = %v", sums)
	}
	for name, in := range map[string]string{
		"no name":   h + "\n",
		"short":     "abcd  pim.exe\n",
		"not hex":   strings.Repeat("z", 64) + "  pim.exe\n",
		"duplicate": h + "  pim.exe\n" + h + "  pim.exe\n",
	} {
		if _, err := parseSums(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNewReleaseErrors(t *testing.T) {
	sums := map[string]string{}
	for _, a := range assets {
		sums[a] = strings.Repeat("0", 64)
	}
	if r, err := newRelease("v2.1.0-rc.1", "acme/tool", sums); err != nil || r.Version != "2.1.0-rc.1" || r.WingetID != "acme.tool" {
		t.Errorf("prerelease: %+v, %v", r, err)
	}
	for _, tag := range []string{"1.0.0", "v1.0", "vx.y.z", "v1.0.0/../x"} {
		if _, err := newRelease(tag, defaultRepo, sums); err == nil {
			t.Errorf("tag %q accepted", tag)
		}
	}
	for _, repo := range []string{"PiM", "/PiM", "a/b/c"} {
		if _, err := newRelease("v1.0.0", repo, sums); err == nil {
			t.Errorf("repo %q accepted", repo)
		}
	}
	delete(sums, "pim-darwin-arm64")
	if _, err := newRelease("v1.0.0", defaultRepo, sums); err == nil || !strings.Contains(err.Error(), "pim-darwin-arm64") {
		t.Errorf("missing asset: %v", err)
	}
}

func TestRun(t *testing.T) {
	out := t.TempDir()
	if err := run([]string{"--version", "v1.0.0", "--sums", "testdata/SHA256SUMS", "--out", out}, os.Stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "homebrew", "Formula", "pim.rb")); err != nil {
		t.Error(err)
	}
	if err := run([]string{"--sums", "testdata/SHA256SUMS", "--out", out}, os.Stderr); err == nil {
		t.Error("no --version accepted")
	}
	if err := run([]string{"--version", "v1.0.0", "--sums", filepath.Join(out, "missing")}, os.Stderr); err == nil {
		t.Error("missing sums accepted")
	}
}
