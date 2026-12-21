package recon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/graph"
)

// minDuration runs f a few times and returns its fastest run, which is the
// least disturbed by other work on the machine.
func minDuration(f func()) time.Duration {
	best := time.Duration(1<<63 - 1)
	for range 3 {
		start := time.Now()
		f()
		if d := time.Since(start); d < best {
			best = d
		}
	}
	return best
}

// requireLinear checks that doubling n does not quadruple the time, as a
// quadratic parser would, and, without the race detector, that run(n)
// finishes within limit. A busy machine can slow one of the two measurements,
// so the ratio must be wrong in every attempt to fail.
func requireLinear(t *testing.T, n int, limit time.Duration, run func(n int)) {
	t.Helper()
	const attempts = 4
	for attempt := 1; ; attempt++ {
		small := minDuration(func() { run(n) })
		large := minDuration(func() { run(2 * n) })
		slow := !raceEnabled && small > limit
		if !slow && large <= 3*small+50*time.Millisecond {
			return
		}
		if attempt < attempts {
			continue
		}
		if slow {
			t.Fatalf("n=%d took %v, want < %v", n, small, limit)
		}
		t.Fatalf("n=%d took %v but n=%d took %v: not linear", n, small, 2*n, large)
	}
}

// tomlTablesDoc has n distinct [tables] followed by n [[arrays]] with a
// subtable each: the shape that made openTable quadratic.
func tomlTablesDoc(n int) []byte {
	var b strings.Builder
	for i := range n {
		b.WriteString("[t")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString(strconv.Itoa(i))
		b.WriteString("]\nk = 1\n")
	}
	for range n {
		b.WriteString("[[package]]\nname = \"p\"\n[package.dependencies]\nd = \"1\"\n")
	}
	return []byte(b.String())
}

func TestParseTOMLManyTablesIsLinear(t *testing.T) {
	requireLinear(t, 20000, time.Second, func(n int) {
		doc, err := parseTOML(tomlTablesDoc(n))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(doc["package"].([]any)); got != n {
			t.Fatalf("packages = %d, want %d", got, n)
		}
	})
}

func TestParseTOMLSubtablesPerArrayElement(t *testing.T) {
	doc := "[[a]]\n[a.b]\n[[a.c]]\n[a.c.d]\n[[a.c]]\n[a.c.d]\n[[a]]\n[a.b]\n"
	if _, err := parseTOML([]byte(doc)); err != nil {
		t.Fatalf("parseTOML: %v", err)
	}
	for _, doc := range []string{
		"[[a]]\n[a.b]\n[a.b]\n",
		"[[a]]\n[[a.c]]\n[a.c.d]\n[a.c.d]\n",
		"[x]\n[[a]]\n[x]\n",
	} {
		if _, err := parseTOML([]byte(doc)); err == nil || !strings.Contains(err.Error(), "defined twice") {
			t.Errorf("parseTOML(%q) err = %v, want defined twice", doc, err)
		}
	}
}

func TestParseTOMLCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	doc := tomlTablesDoc(5000)
	for name, parse := range map[string]func() error{
		"toml":        func() error { _, err := parseTOMLContext(ctx, doc); return err },
		"Cargo.lock":  func() error { _, err := parseCargoLock(ctx, doc); return err },
		"Cargo.toml":  func() error { _, err := parseCargoManifest(ctx, doc); return err },
		"poetry.lock": func() error { _, err := parsePoetryLock(ctx, doc); return err },
		"uv.lock":     func() error { _, _, err := parseUVLock(ctx, doc); return err },
	} {
		if err := parse(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want context.Canceled", name, err)
		}
	}
}

func TestParseRequirementsContinuationsAreLinear(t *testing.T) {
	// One logical line of n continuations stops at the length limit.
	requireLinear(t, 80000, time.Second, func(n int) {
		data := "pkg==1.0 \\\n" + strings.Repeat("  --hash=sha256:00 \\\n", n) + "\n"
		_, err := parseRequirements(context.Background(), []byte(data))
		if err == nil || !strings.Contains(err.Error(), "line 1: logical line longer than") {
			t.Fatalf("err = %v, want logical line limit on line 1", err)
		}
	})
	// Many short continued requirements all parse.
	requireLinear(t, 20000, time.Second, func(n int) {
		data := strings.Repeat("pkg==1.0 \\\n  --hash=sha256:00\n", n/2)
		deps, err := parseRequirements(context.Background(), []byte(data))
		if err != nil || len(deps) != n/2 {
			t.Fatalf("deps = %d, err = %v, want %d", len(deps), err, n/2)
		}
	})
}

func TestParseRequirementsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := parseRequirements(ctx, []byte("a==1\n")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestRequirementsRedactCredentials(t *testing.T) {
	dir := t.TempDir()
	data := "-e git+https://user:ghp_SECRET123@github.com/o/r.git#egg=thing\n" +
		"-e git+https://user:ghp_SECRET123@github.com/o/noegg.git\n" +
		"pkg @ https://user:hunter2@host.invalid/pkg.whl\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	report, err := g.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ghp_SECRET123", "hunter2"} {
		if strings.Contains(string(report), secret) {
			t.Errorf("report leaks %q: %s", secret, report)
		}
		for _, n := range g.Nodes() {
			if strings.Contains(n.ID, secret) {
				t.Errorf("node ID %q leaks %q", n.ID, secret)
			}
			for k, v := range n.Attrs {
				if strings.Contains(v, secret) {
					t.Errorf("node %q attr %s = %q leaks %q", n.ID, k, v, secret)
				}
			}
		}
	}
	requireNode(t, g, "dependency:pypi:thing@*", graph.Dependency, map[string]string{
		"declared": "-e git+https://***@github.com/o/r.git#egg=thing"})
	requireNode(t, g, "dependency:pypi:pkg@*", graph.Dependency, map[string]string{
		"declared": "pkg @ https://***@host.invalid/pkg.whl"})

}

func TestRequirementsCredentialSplitByContinuation(t *testing.T) {
	// pip joins continuation lines without a separator, so this is one URL
	// whose password is SECRETL1PART.
	data := "lib @ https://deploy:SECRETL\\\n1PART@host.invalid/lib-1.0.tar.gz\n"
	deps, err := parseRequirements(context.Background(), []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 1 {
		t.Fatalf("deps = %+v, want one", deps)
	}
	for _, s := range []string{"SECRETL", "1PART"} {
		for k, v := range deps[0].attrs {
			if strings.Contains(v, s) {
				t.Errorf("attr %s = %q leaks %q", k, v, s)
			}
		}
	}
	if got, want := deps[0].attrs["declared"], "lib @ https://***@host.invalid/lib-1.0.tar.gz"; got != want {
		t.Errorf("declared = %q, want %q", got, want)
	}
}

func TestCargoSourceRedacted(t *testing.T) {
	pkgs := []cargoLockPackage{
		{name: "app", version: "0.1.0", deps: []string{"priv"}},
		{name: "priv", version: "1.0.0", source: "git+https://user:ghp_SECRET123@github.com/o/priv?branch=main#abc"},
	}
	for _, d := range cargoDependencies("app", pkgs) {
		if strings.Contains(d.attrs["source"], "ghp_SECRET123") || strings.Contains(d.version, "ghp_SECRET123") {
			t.Fatalf("dependency %s@%s leaks the token: %v", d.name, d.version, d.attrs)
		}
		if d.attrs["source"] != "git+https://***@github.com/o/priv?branch=main#abc" {
			t.Errorf("source = %q", d.attrs["source"])
		}
	}
}
