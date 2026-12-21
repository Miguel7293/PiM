package recon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// addPythonSeeds seeds f with the fixture manifests named name.
func addPythonSeeds(f *testing.F, names ...string) {
	for _, dir := range []string{"poetry", "uv", "pipenv", "requirements"} {
		for _, name := range names {
			if data, err := os.ReadFile(filepath.Join(pypiTestdata, dir, name)); err == nil {
				f.Add(data)
			}
		}
	}
}

func FuzzParseTOML(f *testing.F) {
	addPythonSeeds(f, "poetry.lock", "uv.lock", "pyproject.toml")
	f.Add([]byte("a = \"\"\"x\\\n  y\"\"\"\nb = [[1], {c = 'd'}]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parseTOML(data)
		parsePoetryLock(context.Background(), data)
		parseUVLock(context.Background(), data)
	})
}

func FuzzParseRequirements(f *testing.F) {
	addPythonSeeds(f, "requirements.txt")
	f.Add([]byte("a==1 \\\n--hash=x\n-e .#egg=b\npkg[x] (>=1) ; os_name == 'nt'\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		deps, err := parseRequirements(context.Background(), data)
		if err != nil {
			return
		}
		for _, d := range deps {
			if d.name == "" || d.version == "" {
				t.Fatalf("empty name or version in %+v", d)
			}
		}
	})
}

func FuzzParsePipfileLock(f *testing.F) {
	addPythonSeeds(f, "Pipfile.lock")
	f.Add([]byte(`{"_meta":{},"default":{"a":{}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsePipfileLock(data)
	})
}
