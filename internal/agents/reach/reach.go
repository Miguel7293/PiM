// Package reach says, for each npm finding, whether the code of the project uses
// the vulnerable function, the package, or a dependency that brings it. It fills
// findings.Usage and nothing else: neither the status, the severity nor the
// priority of a finding depends on it.
//
// The rule behind every decision is that a wrong findings.NotFound is the worst
// result. It is only given when all the code was read and understood and nothing
// names the package; any doubt is findings.UsageUnknown with its reason.
package reach

import (
	"context"
	"fmt"
	"os"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/sourcescan"
	"github.com/Miguel7293/PiM/internal/vulnfuncs"
)

const (
	name      = "reach"
	ecosystem = "npm"
)

// Opener opens the target of a scan as scanrun.OpenTarget does.
type Opener func(target string) (*os.Root, string, error)

// Agent fills the usage of npm findings. Call New.
type Agent struct {
	open   Opener
	limits sourcescan.Limits
}

// New returns the agent. With a nil open it reads nothing, and the usage of every
// npm finding is unknown with the reason SourceDisabled.
func New(open Opener) *Agent { return &Agent{open: open} }

// Name implements orchestrator.Agent.
func (*Agent) Name() string { return name }

var _ orchestrator.Agent = (*Agent)(nil)

// Run implements orchestrator.Agent. A target that cannot be read is not an
// error, because the findings are valid without this agent.
func (a *Agent) Run(ctx context.Context, scan *orchestrator.Scan) error {
	if a == nil || scan == nil || scan.Structure == nil || scan.Findings == nil {
		return fmt.Errorf("reach: missing scan, structure or findings")
	}
	var npm []findings.Finding
	for _, f := range scan.Findings.All() {
		if f.Ecosystem == ecosystem {
			npm = append(npm, f)
		}
	}
	if len(npm) == 0 {
		return nil
	}
	decide, err := a.search(ctx, scan, npm)
	if err != nil {
		return fmt.Errorf("reach: %w", err)
	}
	for _, f := range npm {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("reach: %w", err)
		}
		usage := decide(f)
		if err := scan.Findings.Update(f.ID, func(f *findings.Finding) { f.Usage = &usage }); err != nil {
			return fmt.Errorf("reach: %w", err)
		}
	}
	return nil
}

// search reads the project and returns what decides the usage of a finding.
func (a *Agent) search(ctx context.Context, scan *orchestrator.Scan, npm []findings.Finding) (func(findings.Finding) findings.Usage, error) {
	always := func(reason string) func(findings.Finding) findings.Usage {
		return func(findings.Finding) findings.Usage { return unknown(reason) }
	}
	if a.open == nil {
		return always(SourceDisabled), nil
	}
	catalog, err := vulnfuncs.Default()
	if err != nil {
		return nil, err
	}
	root, _, err := a.open(scan.Target)
	if err != nil {
		return always(TargetUnreadable), nil
	}
	defer root.Close()

	deps := newDependencies(scan.Structure)
	var proj *project
	res, err := sourcescan.Search(ctx, root, a.limits, func(packageDirs []string) []string {
		// Search notices that ctx is done, so a partial project is never used.
		proj = loadProject(ctx, root, packageDirs)
		if ctx.Err() != nil {
			return nil
		}
		deps.addProject(proj)
		return deps.searchTerms(npm)
	})
	if err != nil {
		return nil, err
	}
	d, err := newDecider(ctx, catalog, deps, proj, res)
	if err != nil {
		return nil, err
	}
	return d.usage, nil
}

func unknown(reason string) findings.Usage {
	return findings.Usage{State: findings.UsageUnknown, Reason: reason}
}
