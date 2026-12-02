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
	// The analyzer builds the attack graph from the findings' current verdicts,
	// but it runs before the verifier, so on the first pass every verdict is
	// still a candidate. Whenever the verifier moves any verdict the graph is
	// stale, so the analyzer is run again to rebuild it from the verified
	// statuses. The verifier reads only the findings' evidence and the
	// structure graph, neither of which the analyzer writes, so it does not
	// repeat once it has run; MaxRounds caps the work regardless.
	runAnalyzer, runVerifier := true, true
	for round := 0; round < rounds; round++ {
		if p.Analyzer != nil && runAnalyzer {
			if err := RunSequential(ctx, scan, sink, p.Analyzer); err != nil {
				return err
			}
			runAnalyzer = false
		}
		if p.Analyzer == nil || p.Verifier == nil || !runVerifier {
			break
		}
		before := map[string]findings.Status{}
		if scan.Findings != nil {
			for _, f := range scan.Findings.All() {
				before[f.ID] = f.Status
			}
		}
		if err := RunSequential(ctx, scan, sink, p.Verifier); err != nil {
			return err
		}
		runVerifier = false
		changed := 0
		if scan.Findings != nil {
			for _, f := range scan.Findings.All() {
				if status, ok := before[f.ID]; ok && status != f.Status {
					changed++
				}
			}
		}
		if changed == 0 || round+1 >= rounds {
			break
		}
		runAnalyzer = true
		sink.Emit(Event{Time: time.Now().UTC(), ScanID: scan.ID, Agent: p.Analyzer.Name(), Kind: Progress, Message: fmt.Sprintf("re-ejecutando el analisis: %d veredicto(s) cambiaron en la ronda %d", changed, round+1)})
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
