package orchestrator

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/methodology"
)

func testFinding(t *testing.T, set *findings.Set, id string, status findings.Status, techniques ...findings.Technique) {
	t.Helper()
	if err := set.Add(findings.Finding{ID: id, ComponentID: id, VulnID: id, Agent: "test", Severity: findings.High, Status: status, Evidence: []findings.Evidence{{Kind: findings.Advisory}}, Techniques: techniques}); err != nil {
		t.Fatal(err)
	}
}

func TestPipelineRounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		promote bool // the verifier moves a verdict this round
		max     int
		want    []string
	}{
		// A changed verdict makes the graph stale, so the analyzer runs again;
		// the verifier reads only evidence and structure, so it does not repeat.
		{"promoted", true, 2, []string{"collect", "analyze", "verify", "analyze"}},
		// No verdict moves: nothing to rebuild, so neither agent repeats.
		{"stable", false, 2, []string{"collect", "analyze", "verify"}},
		// The MaxRounds cap stops the extra analyzer pass even when a verdict moved.
		{"limit", true, 1, []string{"collect", "analyze", "verify"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Scan{Findings: &findings.Set{}}
			testFinding(t, s.Findings, "f", findings.Candidate)
			var calls []string
			agent := func(name string, fn func(*Scan)) Agent {
				return fakeAgent{name, func(_ context.Context, s *Scan) error { calls = append(calls, name); fn(s); return nil }}
			}
			collector := agent("collect", func(*Scan) {})
			analyzer := agent("analyze", func(s *Scan) { s.Attack = &graph.AttackGraph{} })
			verifier := agent("verify", func(s *Scan) {
				if !tc.promote {
					return
				}
				if err := s.Findings.Update("f", func(f *findings.Finding) { f.Status = findings.Supported }); err != nil {
					t.Fatal(err)
				}
			})
			sink := &eventSink{}
			p := Pipeline{Collectors: []Agent{collector}, Analyzer: analyzer, Verifier: verifier, MaxRounds: tc.max, Paths: func(*Scan) []graph.AttackPath { return []graph.AttackPath{{Priority: 1}} }}
			if err := p.Run(context.Background(), s, sink); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(calls, tc.want) || len(s.Paths) != 1 || s.Coverage == nil {
				t.Fatalf("calls %v", calls)
			}
			// Progress is emitted exactly when the analyzer is rerun.
			wantProgress := tc.promote && tc.max > 1
			progress := false
			for _, e := range sink.events {
				if e.Kind == Progress {
					progress = true
				}
			}
			if progress != wantProgress {
				t.Fatalf("progress %v, want %v", progress, wantProgress)
			}
		})
	}
}

func TestPipelinePartialErrorsAndCancellation(t *testing.T) {
	if err := (Pipeline{}).Run(context.Background(), &Scan{}, nil); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("broken")
	p := Pipeline{Analyzer: fakeAgent{"analyzer", func(context.Context, *Scan) error { return failure }}}
	if err := p.Run(context.Background(), &Scan{}, nil); !errors.Is(err, failure) || !strings.Contains(err.Error(), "analyzer") {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (Pipeline{}).Run(ctx, &Scan{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCoverage(t *testing.T) {
	tech, ok := methodology.TechniqueByID("T1059")
	if !ok || len(tech.Tactics) == 0 {
		t.Fatal("missing technique")
	}
	s := &Scan{Findings: &findings.Set{}}
	attack := findings.Technique{Framework: findings.ATTACK, ID: tech.ID}
	testFinding(t, s.Findings, "one", findings.Supported, attack, findings.Technique{Framework: findings.ATTACK, ID: "1059"})
	testFinding(t, s.Findings, "two", findings.Unsupported, attack)
	c := ComputeCoverage(s, []string{tech.Tactics[0]})
	tactics := methodology.Tactics()
	if len(c.Tactics) != len(tactics) {
		t.Fatal(len(c.Tactics))
	}
	for i, item := range c.Tactics {
		want := 0
		for _, id := range tech.Tactics {
			if id == item.ID {
				want = 1
			}
		}
		if item.ID != tactics[i].ID || item.Findings != want || item.Reviewed != (item.ID == tech.Tactics[0]) {
			t.Fatalf("%+v", item)
		}
	}
}
