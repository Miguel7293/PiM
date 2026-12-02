package verifier

import (
	"context"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
)

const (
	stdlibMin    = "dependency:go:stdlib@1.25.0"
	stdlibExact  = "dependency:go:stdlib@1.27.4"
	stdlibOrphan = "dependency:go:stdlib@1.24.0"
)

// goStructure extends structure with stdlib nodes from a go directive and
// from a toolchain directive, plus an unreachable go-directive node.
func goStructure(t *testing.T) *graph.StructureGraph {
	t.Helper()
	g := structure(t)
	for _, n := range []graph.Node{
		{ID: stdlibMin, Kind: graph.Dependency, Label: "stdlib", Attrs: map[string]string{"version_source": "go_directive"}},
		{ID: stdlibExact, Kind: graph.Dependency, Label: "stdlib", Attrs: map[string]string{"version_source": "toolchain"}},
		{ID: stdlibOrphan, Kind: graph.Dependency, Label: "stdlib", Attrs: map[string]string{"version_source": "go_directive"}},
	} {
		if err := g.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, to := range []string{stdlibMin, stdlibExact} {
		if err := g.AddEdge(graph.Edge{From: gomod, To: to, Kind: graph.DependsOn}); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func goFinding(node string, sev findings.Severity) findings.Finding {
	f := finding(node, sev)
	f.Ecosystem, f.Package = "Go", "stdlib"
	f.VulnID, f.Aliases = "GO-2025-0001", []string{"CVE-2025-0001"}
	return f
}

func TestDecideGoDirective(t *testing.T) {
	g := goStructure(t)
	tests := []struct {
		name   string
		f      findings.Finding
		status findings.Status
		reason string
		detail []string
	}{
		{"go directive", goFinding(stdlibMin, findings.High), findings.Candidate, ReasonGoDirective,
			[]string{"version minima declarada en go.mod", "toolchain", "produccion: " + gomod + " -> " + stdlibMin}},
		{"toolchain is exact", goFinding(stdlibExact, findings.High), findings.Supported, ReasonSupported,
			[]string{"produccion: " + gomod + " -> " + stdlibExact}},
		{"go directive unreachable", goFinding(stdlibOrphan, findings.High), findings.Unsupported, ReasonUnreachable, nil},
		{"go module dependency", finding(godep, findings.High), findings.Supported, ReasonSupported,
			[]string{"produccion: " + gomod + " -> " + godep}},
		{"npm dependency", finding(direct, findings.High), findings.Supported, ReasonSupported,
			[]string{"produccion: " + app + " -> " + direct}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Decide(tt.f, g)
			if d.Status != tt.status || d.Reason != tt.reason {
				t.Fatalf("got %s (%s), want %s (%s)", d.Status, d.Reason, tt.status, tt.reason)
			}
			if tt.detail == nil {
				if d.Reachability != nil {
					t.Fatalf("unexpected reachability %+v", d.Reachability)
				}
				return
			}
			r := d.Reachability
			if r == nil || r.Kind != findings.Reachability || r.Source != "verifier" {
				t.Fatalf("reachability %+v", r)
			}
			for _, want := range tt.detail {
				if !strings.Contains(r.Detail, want) {
					t.Fatalf("detail %q lacks %q", r.Detail, want)
				}
			}
		})
	}
}

func TestGoDirectiveSkipsModel(t *testing.T) {
	s := newScan(t, goFinding(stdlibMin, findings.Critical), goFinding(stdlibExact, findings.Critical))
	s.Structure = goStructure(t)
	a := New(models.FakeModel{Response: `{"verdict":"likely","reason":"reachable"}`})
	for run := 0; run < 2; run++ {
		if err := a.Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		for _, f := range s.Findings.All() {
			var chains int
			for _, e := range f.Evidence {
				if e.Kind == findings.Reachability && e.Source == "verifier" {
					chains++
				}
			}
			if chains != 1 {
				t.Fatalf("run %d, %s: %d reachability entries", run, f.ComponentID, chains)
			}
			switch f.ComponentID {
			case stdlibMin:
				if f.Status != findings.Candidate || len(modelEvidence(f)) != 0 {
					t.Fatalf("go directive: status %s, model evidence %+v", f.Status, modelEvidence(f))
				}
			case stdlibExact:
				if f.Status != findings.Supported || len(modelEvidence(f)) != 1 {
					t.Fatalf("toolchain: status %s, model evidence %+v", f.Status, modelEvidence(f))
				}
			}
		}
	}
}
