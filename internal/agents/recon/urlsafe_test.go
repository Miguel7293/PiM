package recon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/graph"
)

func TestRedactURLCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"git+https://user:ghp_SECRET123@github.com/o/r.git#egg=thing": "git+https://***@github.com/o/r.git#egg=thing",
		"pkg @ https://user:hunter2@host.invalid/pkg.whl":             "pkg @ https://***@host.invalid/pkg.whl",
		"git+ssh://git@github.com/o/r.git@v1.0":                       "git+ssh://***@github.com/o/r.git@v1.0",
		"https://token@host.invalid/x":                                "https://***@host.invalid/x",
		// An unescaped '@' or a bad escape in the password makes the URL unparseable.
		"https://user:p@ss@host.invalid/x":     "https://***@host.invalid/x",
		"https://user:p%zz@host.invalid/x":     "https://***@host.invalid/x",
		"--index-url=https://u:pw@host/simple": "--index-url=https://***@host/simple",
		"https://user:p/w@host.invalid/x":      "https://***@host.invalid/x",
		"https://user:a://b@host.invalid/x":    "https://***@host.invalid/x",
		// Text before the scheme is not part of the URL.
		"priv@https://pkg.invalid/priv@abc123":         "priv@https://pkg.invalid/priv@abc123",
		"priv@https://u:pw@host.invalid/@scope/p.tgz":  "priv@https://***@host.invalid/@scope/p.tgz",
		"--editable=git+https://host.invalid/r.git@v1": "--editable=git+https://host.invalid/r.git@v1",
		"https://proxy.invalid/https://u:pw@h/x@1":     "https://proxy.invalid/https://***@h/x@1",
		"https://a:b@h/?u=https://c:pw@h/x":            "https://***@h/?u=https://***@h/x",
		// Without credentials nothing changes, not even escaping.
		"git+https://host.invalid/r.git@v1.0#egg=x": "git+https://host.invalid/r.git@v1.0#egg=x",
		"https://host.invalid/a%2Fb":                "https://host.invalid/a%2Fb",
		"requests==2.0":                             "requests==2.0",
		"user@example.invalid":                      "user@example.invalid",
	} {
		if got := redactURLCredentials(in); got != want {
			t.Errorf("redactURLCredentials(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzRedactURLCredentials(f *testing.F) {
	f.Add("https://user:secret@host/x")
	f.Add("a https://u:secret@h b git+ssh://secret@h")
	f.Fuzz(func(t *testing.T, s string) {
		got := redactURLCredentials(s)
		if !strings.Contains(s, "://") && got != s {
			t.Fatalf("changed text without a URL: %q -> %q", s, got)
		}
		if redactURLCredentials(got) != got {
			t.Fatalf("not idempotent: %q -> %q", s, got)
		}
	})
}

// requireNoLeak scans root and fails if secret shows up in the graph, in
// any node ID or attribute, or in the error.
func requireNoLeak(t *testing.T, root, secret string) (*graph.StructureGraph, error) {
	t.Helper()
	g, err := Scan(context.Background(), root)
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks %q: %v", secret, err)
	}
	if g == nil {
		return nil, err
	}
	report, jerr := g.MarshalJSON()
	if jerr != nil {
		t.Fatal(jerr)
	}
	if strings.Contains(string(report), secret) {
		t.Fatalf("graph leaks %q: %s", secret, report)
	}
	return g, err
}

func TestNodeLockfilesRedactCredentials(t *testing.T) {
	t.Run("package-lock v1 git version", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"priv":"git+https://deploy:SECRETA1@github.com/o/priv.git"}}`)
		writeFixture(t, root, "package-lock.json", `{"name":"app","version":"1.0.0","lockfileVersion":1,"requires":true,"dependencies":{
			"priv":{"version":"git+https://deploy:SECRETA1@github.com/o/priv.git#0123456789abcdef0123456789abcdef01234567"}}}`)
		g, err := requireNoLeak(t, root, "SECRETA1")
		if err != nil {
			t.Fatal(err)
		}
		requireNode(t, g, "dependency:npm:priv@git+https://***@github.com/o/priv.git#0123456789abcdef0123456789abcdef01234567",
			graph.Dependency, map[string]string{"version": "git+https://***@github.com/o/priv.git#0123456789abcdef0123456789abcdef01234567"})
	})
	t.Run("pnpm-lock v9 tarball key without version", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"priv":"https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz"}}`)
		writeFixture(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      priv:\n"+
			"        specifier: https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz\n"+
			"        version: https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz\n\n"+
			"packages:\n\n  priv@https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz:\n"+
			"    resolution: {tarball: https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz}\n\n"+
			"snapshots:\n\n  priv@https://deploy:SECRETC1@host.invalid/priv-1.0.0.tgz: {}\n")
		if _, err := requireNoLeak(t, root, "SECRETC1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("yarn.lock entry without version", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"priv":"https://deploy:SECRETY@host.invalid/priv.tgz"}}`)
		writeFixture(t, root, "yarn.lock", "# yarn lockfile v1\n\n\"priv@https://deploy:SECRETY@host.invalid/priv.tgz\":\n  resolved \"https://deploy:SECRETY@host.invalid/priv.tgz\"\n")
		_, err := requireNoLeak(t, root, "SECRETY")
		if err == nil || !strings.Contains(err.Error(), "has no version") {
			t.Fatalf("err = %v, want an entry without version", err)
		}
	})
}

func hasEdge(g *graph.StructureGraph, from, to string) bool {
	for _, e := range g.Edges() {
		if e.From == from && e.To == to {
			return true
		}
	}
	return false
}

func TestRedactedParentsKeepTheirEdges(t *testing.T) {
	for spec, clean := range map[string]string{
		"https://pkg.pr.new/priv@abc123":                "https://pkg.pr.new/priv@abc123",
		"https://host.invalid/@scope/priv.tgz":          "https://host.invalid/@scope/priv.tgz",
		"https://u:SECRET@host.invalid/@scope/priv.tgz": "https://***@host.invalid/@scope/priv.tgz",
		"https://u:SECRET@host.invalid/priv.tgz":        "https://***@host.invalid/priv.tgz",
		// Does not parse, so the fallback applies.
		"https://u:SECRET@x@host.invalid/priv.tgz": "https://***@host.invalid/priv.tgz",
	} {
		t.Run(spec, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"priv":"`+spec+`"}}`)
			writeFixture(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      priv:\n"+
				"        specifier: "+spec+"\n        version: "+spec+"\n\n"+
				"packages:\n\n  child@1.0.0:\n    resolution: {integrity: sha512-x}\n\n  priv@"+spec+":\n    resolution: {tarball: "+spec+"}\n\n"+
				"snapshots:\n\n  child@1.0.0: {}\n\n  priv@"+spec+":\n    dependencies:\n      child: 1.0.0\n")
			g, err := requireNoLeak(t, root, "SECRET")
			if err != nil {
				t.Fatal(err)
			}
			priv, child := "dependency:npm:priv@"+clean, "dependency:npm:child@1.0.0"
			requireNode(t, g, priv, graph.Dependency, map[string]string{"version": clean, "declared": clean})
			if !hasEdge(g, priv, child) || !hasEdge(g, "component:npm:app", priv) {
				t.Fatalf("edges = %+v, want app -> priv -> child", g.Edges())
			}
		})
	}
}

func TestUnknownParentErrorIsRedacted(t *testing.T) {
	err := addProject(&graph.StructureGraph{}, project{name: "app", ecosystem: "npm",
		deps:    []dependency{{name: "child", version: "1.0.0"}},
		parents: map[string][]string{"child@1.0.0": {"gone@https://u:SECRET@h/x"}}})
	if err == nil || !strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v, want a missing node without the credential", err)
	}
}

func TestDependenciesDifferingOnlyInCredentialsMerge(t *testing.T) {
	const id = "dependency:npm:priv@https://***@h.invalid/p.tgz"
	t.Run("manifest", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"priv":"https://a:SECRET1@h.invalid/p.tgz"},
			"devDependencies":{"priv":"https://b:SECRET2@h.invalid/p.tgz"}}`)
		g, err := requireNoLeak(t, root, "SECRET")
		if err != nil {
			t.Fatal(err)
		}
		requireNode(t, g, id, graph.Dependency, map[string]string{"scope": "prod,dev"})
		if n := len(g.Edges()); n != 1 {
			t.Fatalf("edges = %+v, want one", g.Edges())
		}
	})
	t.Run("lockfile", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "package.json", `{"name":"app","dependencies":{"a":"1.0.0"},"devDependencies":{"b":"1.0.0"}}`)
		writeFixture(t, root, "package-lock.json", `{"name":"app","lockfileVersion":1,"requires":true,"dependencies":{
			"a":{"version":"1.0.0","requires":{"priv":"*"},"dependencies":{"priv":{"version":"https://a:SECRET1@h.invalid/p.tgz"}}},
			"b":{"version":"1.0.0","dev":true,"requires":{"priv":"*"},"dependencies":{"priv":{"version":"https://b:SECRET2@h.invalid/p.tgz","dev":true}}}}}`)
		g, err := requireNoLeak(t, root, "SECRET")
		if err != nil {
			t.Fatal(err)
		}
		requireNode(t, g, id, graph.Dependency, map[string]string{"scope": "prod,dev", "indirect": "true"})
		if !hasEdge(g, "dependency:npm:a@1.0.0", id) || !hasEdge(g, "dependency:npm:b@1.0.0", id) {
			t.Fatalf("edges = %+v, want priv under a and b", g.Edges())
		}
	})
}

func TestEditableRevisionIsNotOverRedacted(t *testing.T) {
	d, ok, err := parseRequirementLine("--editable=git+https://host.invalid/r.git@v1")
	if err != nil || !ok || d.name != "git+https://host.invalid/r.git@v1" {
		t.Fatalf("name = %q, ok = %v, err = %v", d.name, ok, err)
	}
}

func TestRedactErrorKeepsIdentity(t *testing.T) {
	base := errors.New("boom https://u:SECRET@h/x")
	err := redactError(fmt.Errorf("wrap: %w", base))
	if strings.Contains(err.Error(), "SECRET") || !errors.Is(err, base) {
		t.Fatalf("redactError = %v (Is base: %v)", err, errors.Is(err, base))
	}
	if plain := errors.New("plain"); redactError(plain) != plain {
		t.Fatal("an error without credentials must be returned unchanged")
	}
}
