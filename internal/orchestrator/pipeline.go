package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
)

type Pipeline struct {
	Collectors []Agent
	Analyzer   Agent
	Verifier   Agent
	Paths      func(*Scan) []graph.AttackPath
	MaxRounds  int
	Reviewable []string
}

func (p Pipeline) Run(ctx context.Context, scan *Scan, sink Sink) error {
	if err := RunSequential(ctx, scan, sink, p.Collectors...); err != nil {
		return err
	}
	if sink == nil {
		sink = NopSink{}
	}
	rounds := p.MaxRounds
	if rounds <= 0 {
		rounds = 2
	}
	for round := 0; round < rounds; round++ {
		if p.Analyzer != nil {
			if err := RunSequential(ctx, scan, sink, p.Analyzer); err != nil {
				return err
			}
		}
		before := map[string]findings.Status{}
		if scan.Findings != nil && scan.Attack != nil {
			used := map[string]bool{}
			for _, edge := range scan.Attack.Edges() {
				if edge.Kind == graph.AttackStep {
					used[edge.Attrs["finding"]] = true
				}
			}
			for _, f := range scan.Findings.All() {
				if used[f.ID] {
					before[f.ID] = f.Status
				}
			}
		}
		if p.Verifier != nil {
			if err := RunSequential(ctx, scan, sink, p.Verifier); err != nil {
				return err
			}
		}
		changed := 0
		if scan.Findings != nil {
			for _, f := range scan.Findings.All() {
				if status, ok := before[f.ID]; ok && status != findings.Unsupported && f.Status == findings.Unsupported {
					changed++
				}
			}
		}
		if changed == 0 || p.Analyzer == nil || p.Verifier == nil {
			break
		}
		sink.Emit(Event{Time: time.Now().UTC(), ScanID: scan.ID, Agent: p.Verifier.Name(), Kind: Progress, Message: fmt.Sprintf("%d hallazgos usados en aristas rechazados en la ronda %d", changed, round+1)})
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("pipeline: %w", err)
	}
	if p.Paths != nil {
		scan.Paths = p.Paths(scan)
	}
	scan.Coverage = ComputeCoverage(scan, p.Reviewable)
	return nil
}
