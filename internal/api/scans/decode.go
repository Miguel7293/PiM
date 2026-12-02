package scans

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

// storedScan mirrors the JSON of orchestrator.Scan. The graph and findings
// types only marshal, so a stored result is read through these plain structs.
type storedScan struct {
	ID        string                 `json:"id"`
	Target    string                 `json:"target"`
	Scope     string                 `json:"scope"`
	StartedAt time.Time              `json:"started_at"`
	Structure *storedGraph           `json:"structure"`
	Attack    *storedGraph           `json:"attack"`
	Paths     []graph.AttackPath     `json:"paths"`
	Coverage  *orchestrator.Coverage `json:"coverage"`
	Findings  *storedFindings        `json:"findings"`
}

type storedGraph struct {
	Nodes []graph.Node `json:"nodes"`
	Edges []graph.Edge `json:"edges"`
}

type storedFindings struct {
	Findings []findings.Finding `json:"findings"`
	Gaps     []findings.Gap     `json:"gaps"`
}

func decodeStored(data []byte) (*storedScan, error) {
	var s storedScan
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("decode stored scan: %w", err)
	}
	if s.Findings == nil {
		s.Findings = &storedFindings{}
	}
	return &s, nil
}

func (g *storedGraph) fill(dst *graph.Graph) error {
	if g == nil {
		return nil
	}
	for _, n := range g.Nodes {
		if err := dst.AddNode(n); err != nil {
			return err
		}
	}
	for _, e := range g.Edges {
		if err := dst.AddEdge(e); err != nil {
			return err
		}
	}
	return nil
}

// scan rebuilds the orchestrator.Scan, as the reporter needs it.
func (s *storedScan) scan() (*orchestrator.Scan, error) {
	result := &orchestrator.Scan{ID: s.ID, Target: s.Target, Scope: s.Scope, StartedAt: s.StartedAt, Paths: s.Paths, Coverage: s.Coverage, Findings: &findings.Set{}}
	if s.Structure != nil {
		result.Structure = &graph.StructureGraph{}
		if err := s.Structure.fill(&result.Structure.Graph); err != nil {
			return nil, fmt.Errorf("rebuild structure graph: %w", err)
		}
	}
	if s.Attack != nil {
		result.Attack = &graph.AttackGraph{}
		if err := s.Attack.fill(&result.Attack.Graph); err != nil {
			return nil, fmt.Errorf("rebuild attack graph: %w", err)
		}
	}
	for _, f := range s.Findings.Findings {
		if err := result.Findings.Add(f); err != nil {
			return nil, fmt.Errorf("rebuild findings: %w", err)
		}
	}
	for _, g := range s.Findings.Gaps {
		if err := result.Findings.AddGap(g); err != nil {
			return nil, fmt.Errorf("rebuild findings: %w", err)
		}
	}
	return result, nil
}
