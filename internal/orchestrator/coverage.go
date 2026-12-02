package orchestrator

import (
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/methodology"
)

func ComputeCoverage(scan *Scan, reviewable []string) *Coverage {
	reviewed := map[string]bool{}
	for _, id := range reviewable {
		reviewed[id] = true
	}
	counts := map[string]int{}
	if scan != nil && scan.Findings != nil {
		for _, f := range scan.Findings.All() {
			if f.Status == findings.Unsupported {
				continue
			}
			seen := map[string]bool{}
			for _, t := range f.Techniques {
				if t.Framework == findings.ATTACK {
					if tech, ok := methodology.TechniqueByID(t.ID); ok {
						for _, tactic := range tech.Tactics {
							seen[tactic] = true
						}
					}
				}
			}
			for id := range seen {
				counts[id]++
			}
		}
	}
	coverage := &Coverage{}
	for _, t := range methodology.Tactics() {
		coverage.Tactics = append(coverage.Tactics, TacticCoverage{ID: t.ID, Name: t.Name, Reviewed: reviewed[t.ID], Findings: counts[t.ID]})
	}
	return coverage
}
