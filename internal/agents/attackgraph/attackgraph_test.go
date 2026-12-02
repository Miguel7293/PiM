package attackgraph

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

var update = flag.Bool("update", false, "rewrite golden files")

type fixtureFinding struct {
	component, vuln, cwe string
	priority             float64
	status               findings.Status
}

var fixture = []fixtureFinding{
	{"dep:prod-a", "VULN-CRED", "CWE-798", 0.5, findings.Candidate},
	{"dep:both", "VULN-AUTH", "CWE-287", 0.9, findings.Supported},
	{"dep:prod-a", "VULN-EXEC", "CWE-494", 0.3, findings.Candidate},
	{"dep:prod-a", "VULN-DOS", "CWE-400", 0.7, findings.Candidate},
	{"dep:dev-b", "VULN-DEV", "CWE-798", 1, findings.Candidate},
	{"dep:prod-a", "VULN-UNSUP", "CWE-287", 1, findings.Unsupported},
	{"app", "VULN-NOCWE", "", 0.2, findings.Candidate},
}

func newScan(t *testing.T, order []int) *orchestrator.Scan {
	t.Helper()
	s := &graph.StructureGraph{}
	for _, n := range []graph.Node{
		{ID: "app", Kind: graph.Component, Label: "app"},
		{ID: "dep:prod-a", Kind: graph.Dependency, Label: "a", Attrs: map[string]string{"scope": "prod"}},
		{ID: "dep:both", Kind: graph.Dependency, Label: "both", Attrs: map[string]string{"scope": "prod,dev"}},
		{ID: "dep:dev-b", Kind: graph.Dependency, Label: "b", Attrs: map[string]string{"scope": "dev"}},
	} {
		if err := s.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	set := &findings.Set{}
	for _, i := range order {
		ff := fixture[i]
		f := findings.Finding{ID: ff.vuln, ComponentID: ff.component, VulnID: ff.vuln, Severity: findings.High,
			Score: findings.Score{Priority: ff.priority}, Status: ff.status, Agent: "osint",
			Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "OSV", Detail: ff.vuln}}}
		if ff.cwe != "" {
			f.Techniques = []findings.Technique{{Framework: findings.CWE, ID: ff.cwe}}
		}
		if err := set.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	return &orchestrator.Scan{ID: "scan", Structure: s, Findings: set}
}

func identity() []int {
	order := make([]int, len(fixture))
	for i := range order {
		order[i] = i
	}
	return order
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden; rerun with -update and review", name)
	}
}

func TestRunFixture(t *testing.T) {
	scan := newScan(t, identity())
	a := New()
	if a.Name() != "attackgraph" {
		t.Fatal(a.Name())
	}
	if err := orchestrator.RunSequential(context.Background(), scan, nil, a); err != nil {
		t.Fatal(err)
	}
	if scan.Attack == nil {
		t.Fatal("scan.Attack not set")
	}
	for _, e := range scan.Attack.Edges() {
		switch e.Attrs["finding"] {
		case "VULN-DEV", "VULN-UNSUP", "VULN-NOCWE":
			t.Fatalf("unexpected step %+v", e)
		}
		for _, k := range []string{"technique", "tactic", "finding", "capec"} {
			if e.Attrs[k] == "" {
				t.Fatalf("step without %s: %+v", k, e)
			}
		}
	}
	paths := a.Paths()
	if len(paths) == 0 || len(paths) > DefaultMaxPaths {
		t.Fatalf("paths: %d", len(paths))
	}
	var toData bool
	for _, p := range paths {
		if p.States[0] == StateNone && p.States[len(p.States)-1] == StateData {
			toData = true
		}
	}
	if !toData {
		t.Fatal("no path from none to data")
	}
	if !reflect.DeepEqual(paths, Paths(scan, DefaultMaxPaths, DefaultMaxLen)) {
		t.Fatal("Agent.Paths and Paths disagree")
	}

	gaps := scan.Findings.Gaps()
	if len(gaps) != 1 || gaps[0] != (findings.Gap{ComponentID: "app", Agent: "attackgraph", Reason: "no CWE to map"}) {
		t.Fatalf("gaps: %+v", gaps)
	}
	for _, f := range scan.Findings.All() {
		frameworks := map[findings.Framework]int{}
		for _, tech := range f.Techniques {
			frameworks[tech.Framework]++
		}
		enriched := frameworks[findings.CAPEC] > 0 && frameworks[findings.ATTACK] > 0
		switch f.ID {
		case "VULN-DEV", "VULN-UNSUP", "VULN-NOCWE":
			if enriched {
				t.Fatalf("%s enriched: %+v", f.ID, f.Techniques)
			}
		default:
			if !enriched {
				t.Fatalf("%s not enriched: %+v", f.ID, f.Techniques)
			}
		}
	}

	graphJSON, err := scan.Attack.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	pathsJSON, err := graph.MarshalPaths(paths)
	if err != nil {
		t.Fatal(err)
	}
	findingsJSON, err := scan.Findings.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "attack.golden.json", graphJSON)
	golden(t, "paths.golden.json", pathsJSON)
	golden(t, "findings.golden.json", findingsJSON)

	// Running again rebuilds the same graph and adds no duplicate techniques.
	if err := New().Run(context.Background(), scan); err != nil {
		t.Fatal(err)
	}
	again, _ := scan.Findings.MarshalJSON()
	if !bytes.Equal(again, findingsJSON) {
		t.Fatal("second run changed findings")
	}
}

// TestInitialAccessExposedDependency covers the T1190 step added for a
// supported finding on an exposed production dependency, and the cases that
// must not add it: a candidate finding, a dev dependency, and a production
// dependency whose component exposes no entry point.
func TestInitialAccessExposedDependency(t *testing.T) {
	s := &graph.StructureGraph{}
	for _, n := range []graph.Node{
		{ID: "app", Kind: graph.Component, Label: "app"},
		{ID: "lib", Kind: graph.Component, Label: "lib"},
		{ID: "entry", Kind: graph.Entrypoint, Label: "server.js"},
		{ID: "dep:prod", Kind: graph.Dependency, Label: "prod", Attrs: map[string]string{"scope": "prod"}},
		{ID: "dep:trans", Kind: graph.Dependency, Label: "trans", Attrs: map[string]string{"scope": "prod"}},
		{ID: "dep:dev", Kind: graph.Dependency, Label: "dev", Attrs: map[string]string{"scope": "dev"}},
		{ID: "dep:noentry", Kind: graph.Dependency, Label: "noentry", Attrs: map[string]string{"scope": "prod"}},
	} {
		if err := s.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []graph.Edge{
		{From: "app", To: "entry", Kind: graph.Exposes},
		{From: "app", To: "dep:prod", Kind: graph.DependsOn},
		{From: "app", To: "dep:dev", Kind: graph.DependsOn},
		{From: "dep:prod", To: "dep:trans", Kind: graph.DependsOn}, // transitive, still exposed
		{From: "lib", To: "dep:noentry", Kind: graph.DependsOn},    // lib exposes nothing
	} {
		if err := s.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	set := &findings.Set{}
	// id -> whether it must gain a T1190 initial-access step.
	cases := []struct {
		id        string
		component string
		status    findings.Status
		want      bool
	}{
		{"F-SUP-PROD", "dep:prod", findings.Supported, true},
		{"F-SUP-TRANS", "dep:trans", findings.Supported, true},
		{"F-CAND-PROD", "dep:prod", findings.Candidate, false},
		{"F-SUP-DEV", "dep:dev", findings.Supported, false},
		{"F-SUP-NOENTRY", "dep:noentry", findings.Supported, false},
	}
	for _, c := range cases {
		if err := set.Add(findings.Finding{ID: c.id, ComponentID: c.component, VulnID: c.id, Severity: findings.High,
			Status: c.status, Agent: "osint", Evidence: []findings.Evidence{{Kind: findings.Advisory, Source: "OSV", Detail: c.id}}}); err != nil {
			t.Fatal(err)
		}
	}
	scan := &orchestrator.Scan{ID: "scan", Structure: s, Findings: set}
	if err := New().Run(context.Background(), scan); err != nil {
		t.Fatal(err)
	}

	gotEdge := map[string]bool{}
	for _, e := range scan.Attack.Edges() {
		if e.From != StateNone || e.To != StateFoothold {
			continue
		}
		if e.Attrs["basis"] != basisExposed {
			t.Fatalf("initial-access step without basis: %+v", e)
		}
		if e.Attrs["technique"] != TechniqueInitialAccess || e.Attrs["tactic"] != tacticInitialAccess {
			t.Fatalf("unexpected initial-access step: %+v", e)
		}
		gotEdge[e.Attrs["finding"]] = true
	}
	for _, c := range cases {
		if gotEdge[c.id] != c.want {
			t.Errorf("%s: T1190 edge = %v, want %v", c.id, gotEdge[c.id], c.want)
		}
		f, ok := findByID(scan.Findings.All(), c.id)
		if !ok {
			t.Fatalf("missing finding %s", c.id)
		}
		if hasTechnique(f, TechniqueInitialAccess) != c.want {
			t.Errorf("%s: T1190 technique = %v, want %v", c.id, hasTechnique(f, TechniqueInitialAccess), c.want)
		}
	}

	// A second run adds no duplicate T1190 technique.
	before, _ := scan.Findings.MarshalJSON()
	if err := New().Run(context.Background(), scan); err != nil {
		t.Fatal(err)
	}
	after, _ := scan.Findings.MarshalJSON()
	if !bytes.Equal(before, after) {
		t.Fatal("second run changed findings")
	}
}

func findByID(all []findings.Finding, id string) (findings.Finding, bool) {
	for _, f := range all {
		if f.ID == id {
			return f, true
		}
	}
	return findings.Finding{}, false
}

func hasTechnique(f findings.Finding, id string) bool {
	for _, t := range f.Techniques {
		if t.Framework == findings.ATTACK && t.ID == id {
			return true
		}
	}
	return false
}

func TestDeterministic(t *testing.T) {
	var want []byte
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 5; i++ {
		order := identity()
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		scan := newScan(t, order)
		a := New()
		if err := a.Run(context.Background(), scan); err != nil {
			t.Fatal(err)
		}
		g, _ := scan.Attack.MarshalJSON()
		p, _ := graph.MarshalPaths(a.Paths())
		got := append(g, p...)
		if want == nil {
			want = got
		} else if !bytes.Equal(got, want) {
			t.Fatalf("order %v changed the output", order)
		}
	}
}

func TestRunErrors(t *testing.T) {
	if New().Run(context.Background(), nil) == nil || New().Run(context.Background(), &orchestrator.Scan{}) == nil {
		t.Fatal("accepted incomplete scan")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	scan := newScan(t, identity())
	if err := New().Run(ctx, scan); !errors.Is(err, context.Canceled) {
		t.Fatalf("err: %v", err)
	}
	if scan.Attack != nil {
		t.Fatal("cancelled run set scan.Attack")
	}
	if Paths(nil, 1, 1) != nil || Paths(scan, 1, 1) != nil {
		t.Fatal("paths without an attack graph")
	}
}

// denseGraph links the states of the agent with k parallel steps per
// transition, each scored by prio.
func denseGraph(t *testing.T, k int, prio func(i int) float64) (*graph.AttackGraph, func(graph.Edge) float64) {
	t.Helper()
	g := &graph.AttackGraph{}
	for _, n := range states {
		if err := g.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	scores := map[string]float64{}
	pairs := [][2]string{
		{StateNone, StateFoothold}, {StateFoothold, StatePrivileged}, {StateFoothold, StateCodeExec},
		{StatePrivileged, StateCodeExec}, {StateCodeExec, StateData}, {StateCodeExec, StateImpact},
	}
	n := 0
	for _, pair := range pairs {
		for i := 0; i < k; i++ {
			id := fmt.Sprintf("f%04d", n)
			scores[id] = prio(n)
			n++
			if err := g.AddEdge(graph.Edge{From: pair[0], To: pair[1], Kind: graph.AttackStep, Attrs: map[string]string{"finding": id}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return g, func(e graph.Edge) float64 { return scores[e.Attrs["finding"]] }
}

// bruteForce enumerates every path and sorts it by the order Paths promises.
func bruteForce(g *graph.AttackGraph, maxLen int, prio func(graph.Edge) float64) []graph.AttackPath {
	edges := g.Edges()
	type cand struct {
		path graph.AttackPath
		idx  []int
	}
	var all []cand
	var walk func(at string, states []string, idx []int)
	walk = func(at string, states []string, idx []int) {
		if n, _ := g.Node(at); n.Attrs["goal"] == "true" {
			p := graph.AttackPath{States: append([]string(nil), states...)}
			for _, i := range idx {
				p.Steps = append(p.Steps, edges[i])
				if s := prio(edges[i]); s > p.Priority || len(p.Steps) == 1 {
					p.Priority = s
				}
			}
			all = append(all, cand{p, append([]int(nil), idx...)})
			return
		}
		if len(idx) == maxLen {
			return
		}
		for i, e := range edges {
			if e.From != at {
				continue
			}
			repeated := false
			for _, s := range states {
				repeated = repeated || s == e.To
			}
			if !repeated {
				walk(e.To, append(states, e.To), append(idx, i))
			}
		}
	}
	walk(graph.AttackStart, []string{graph.AttackStart}, nil)
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.path.Priority != b.path.Priority {
			return a.path.Priority > b.path.Priority
		}
		if len(a.idx) != len(b.idx) {
			return len(a.idx) < len(b.idx)
		}
		for k := range a.idx {
			if a.idx[k] != b.idx[k] {
				return a.idx[k] < b.idx[k]
			}
		}
		return false
	})
	result := make([]graph.AttackPath, len(all))
	for i, c := range all {
		result[i] = c.path
	}
	return result
}

func TestPathsMatchBruteForce(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for trial := 0; trial < 20; trial++ {
		g, prio := denseGraph(t, 3, func(int) float64 { return float64(rng.Intn(4)) / 4 })
		for _, maxLen := range []int{1, 3, 4, 6} {
			all := bruteForce(g, maxLen, prio)
			for _, maxPaths := range []int{1, 5, 40, 1000} {
				want := all
				if len(want) > maxPaths {
					want = want[:maxPaths]
				}
				got := g.Paths(maxPaths, maxLen, prio)
				if len(want) == 0 {
					want = nil
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("trial %d maxLen %d maxPaths %d: got %d paths, want %d", trial, maxLen, maxPaths, len(got), len(want))
				}
			}
		}
	}
}

func TestPathsLimitsOnDenseGraph(t *testing.T) {
	// 200 parallel steps per transition: about 1.6e9 complete paths.
	g, prio := denseGraph(t, 200, func(i int) float64 { return float64(i%17) / 16 })
	start := time.Now()
	paths := g.Paths(50, 4, prio)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %v", elapsed)
	}
	if len(paths) != 50 {
		t.Fatalf("paths: %d", len(paths))
	}
	for i, p := range paths {
		if len(p.Steps) > 4 || len(p.States) != len(p.Steps)+1 {
			t.Fatalf("path %d: %+v", i, p)
		}
		if i > 0 {
			prev := paths[i-1]
			if p.Priority > prev.Priority || p.Priority == prev.Priority && len(p.Steps) < len(prev.Steps) {
				t.Fatalf("path %d out of order", i)
			}
		}
	}
	if paths[0].Priority != 1 {
		t.Fatalf("top priority %v", paths[0].Priority)
	}
	if got := g.Paths(10, 2, prio); got != nil {
		t.Fatalf("maxLen 2 allows no path, got %d", len(got))
	}
	if g.Paths(0, 4, prio) != nil || g.Paths(4, 0, prio) != nil {
		t.Fatal("non-positive limits returned paths")
	}
}
