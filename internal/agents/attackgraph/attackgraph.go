// Package attackgraph builds the attack graph: the states an attacker could
// gain, joined by actions labelled with the ATT&CK technique a finding enables.
// It is a hypothesis drawn from evidence; nothing is exploited.
//
// States:
//
//	state:none        Internet, no access (start)
//	state:foothold    initial access to the application
//	state:privileged  credentials or elevated privileges
//	state:code-exec   code execution on the server
//	state:data        access to data (goal)
//	state:impact      impact on availability or integrity (goal)
//
// The tactic of each technique decides the transition:
//
//	Initial Access (TA0001)                      none -> foothold
//	Credential Access (TA0006),
//	Privilege Escalation (TA0004),
//	Stealth (TA0005), Defense Impairment (TA0112) foothold -> privileged
//	Execution (TA0002)                           foothold | privileged -> code-exec
//	Collection (TA0009), Exfiltration (TA0010)   code-exec -> data
//	Impact (TA0040)                              code-exec -> impact
//
// Stealth and Defense Impairment are the tactics ATT&CK split Defense Evasion
// into. Other tactics have no transition and are ignored.
//
// Initial Access has a second basis that does not go through a CWE. A finding
// that is supported (not merely a candidate) on a production dependency which
// an entry-point-exposing component reaches in the structure graph describes a
// vulnerable dependency running inside a public-facing application: the typical
// case of T1190, Exploit Public-Facing Application. Such a finding adds a
// none -> foothold step with technique T1190 and Attrs["basis"]="exposed
// dependency", which tells it apart from the Initial Access steps derived from
// a CWE. This exists because library CWEs almost never map to Initial Access
// on their own, so without it no path could ever leave state:none.
package attackgraph

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/methodology"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

const (
	StateNone       = graph.AttackStart
	StateFoothold   = "state:foothold"
	StatePrivileged = "state:privileged"
	StateCodeExec   = "state:code-exec"
	StateData       = "state:data"
	StateImpact     = "state:impact"
)

// Default limits for the paths an Agent keeps after Run.
const (
	DefaultMaxPaths = 20
	DefaultMaxLen   = 6
)

// TechniqueInitialAccess (T1190, Exploit Public-Facing Application) labels the
// none -> foothold step added for an exposed production dependency; it belongs
// to the Initial Access tactic (TA0001).
const TechniqueInitialAccess = "T1190"

const (
	tacticInitialAccess = "TA0001"
	nameInitialAccess   = "Exploit Public-Facing Application"
	basisExposed        = "exposed dependency"
)

var states = []graph.Node{
	{ID: StateNone, Kind: graph.AttackState, Label: "Internet, no access"},
	{ID: StateFoothold, Kind: graph.AttackState, Label: "Initial access to the application"},
	{ID: StatePrivileged, Kind: graph.AttackState, Label: "Credentials or elevated privileges"},
	{ID: StateCodeExec, Kind: graph.AttackState, Label: "Code execution on the server"},
	{ID: StateData, Kind: graph.AttackState, Label: "Access to data", Attrs: map[string]string{"goal": "true"}},
	{ID: StateImpact, Kind: graph.AttackState, Label: "Impact", Attrs: map[string]string{"goal": "true"}},
}

type transition struct{ from, to string }

// transitions maps an ATT&CK tactic to the state changes it enables. The
// none -> foothold change of Initial Access (TA0001) is also added directly,
// without a tactic lookup, for an exposed production dependency (see Run and
// the package comment on T1190).
var transitions = map[string][]transition{
	"TA0001": {{StateNone, StateFoothold}},
	"TA0006": {{StateFoothold, StatePrivileged}},
	"TA0004": {{StateFoothold, StatePrivileged}},
	"TA0005": {{StateFoothold, StatePrivileged}},
	"TA0112": {{StateFoothold, StatePrivileged}},
	"TA0002": {{StateFoothold, StateCodeExec}, {StatePrivileged, StateCodeExec}},
	"TA0009": {{StateCodeExec, StateData}},
	"TA0010": {{StateCodeExec, StateData}},
	"TA0040": {{StateCodeExec, StateImpact}},
}

// Agent builds scan.Attack from the structure graph and the findings.
type Agent struct {
	MaxPaths, MaxLen int

	mu    sync.Mutex
	paths []graph.AttackPath
}

// New returns an Agent with the default path limits.
func New() *Agent { return &Agent{MaxPaths: DefaultMaxPaths, MaxLen: DefaultMaxLen} }

func (*Agent) Name() string { return "attackgraph" }

var _ orchestrator.Agent = (*Agent)(nil)

// Paths returns the paths computed by the last successful Run.
func (a *Agent) Paths() []graph.AttackPath {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]graph.AttackPath(nil), a.paths...)
}

func (a *Agent) Run(ctx context.Context, scan *orchestrator.Scan) error {
	if a == nil || scan == nil || scan.Structure == nil || scan.Findings == nil {
		return fmt.Errorf("attackgraph: missing agent, scan, structure or findings")
	}
	g := &graph.AttackGraph{}
	for _, n := range states {
		if err := g.AddNode(n); err != nil {
			return fmt.Errorf("attackgraph: %w", err)
		}
	}
	exposed := exposedDeps(scan.Structure)
	for _, f := range scan.Findings.All() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("attackgraph: %w", err)
		}
		if f.Status == findings.Unsupported || devOnly(scan.Structure, f.ComponentID) {
			continue
		}
		var used []findings.Technique
		// Initial access by exposure: a supported finding on a production
		// dependency that a public-facing component reaches is T1190. This is
		// independent of any CWE, so it is added before the CWE-derived steps.
		if f.Status == findings.Supported && exposed[f.ComponentID] {
			if err := g.AddEdge(graph.Edge{From: StateNone, To: StateFoothold, Kind: graph.AttackStep, Attrs: map[string]string{
				"technique": TechniqueInitialAccess,
				"tactic":    tacticInitialAccess,
				"finding":   f.ID,
				"basis":     basisExposed,
			}}); err != nil {
				return fmt.Errorf("attackgraph: %w", err)
			}
			used = append(used, findings.Technique{Framework: findings.ATTACK, ID: TechniqueInitialAccess, Name: nameInitialAccess})
		}
		var cwes []string
		for _, t := range f.Techniques {
			if t.Framework == findings.CWE {
				cwes = append(cwes, t.ID)
			}
		}
		if len(cwes) == 0 {
			if err := scan.Findings.AddGap(findings.Gap{ComponentID: f.ComponentID, Agent: a.Name(), Reason: "no CWE to map"}); err != nil {
				return fmt.Errorf("attackgraph: %w", err)
			}
		} else {
			steps, err := addSteps(g, f.ID, cwes)
			if err != nil {
				return fmt.Errorf("attackgraph: finding %s: %w", f.ID, err)
			}
			used = append(used, steps...)
		}
		if len(used) == 0 {
			continue
		}
		if err := scan.Findings.Update(f.ID, func(f *findings.Finding) { f.Techniques = merge(f.Techniques, used) }); err != nil {
			return fmt.Errorf("attackgraph: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("attackgraph: %w", err)
	}
	scan.Attack = g
	paths := Paths(scan, a.MaxPaths, a.MaxLen)
	a.mu.Lock()
	a.paths = paths
	a.mu.Unlock()
	return nil
}

// Paths ranks the paths of scan.Attack by the priority of the findings that
// enable each step. It returns nil if the attack graph has not been built.
func Paths(scan *orchestrator.Scan, maxPaths, maxLen int) []graph.AttackPath {
	if scan == nil || scan.Attack == nil {
		return nil
	}
	prio := map[string]float64{}
	if scan.Findings != nil {
		for _, f := range scan.Findings.All() {
			prio[f.ID] = f.Score.Priority
		}
	}
	return scan.Attack.Paths(maxPaths, maxLen, func(e graph.Edge) float64 { return prio[e.Attrs["finding"]] })
}

// exposedDeps returns the set of dependency node IDs that a component exposing
// at least one entrypoint reaches through depends_on edges. These are the
// dependencies that run behind a public-facing entry point, transitive
// dependencies included. It never returns nil.
func exposedDeps(structure *graph.StructureGraph) map[string]bool {
	reached := map[string]bool{}
	if structure == nil {
		return reached
	}
	exposing := map[string]bool{}
	dependsOn := map[string][]string{}
	for _, e := range structure.Edges() {
		switch e.Kind {
		case graph.Exposes:
			if n, ok := structure.Node(e.To); ok && n.Kind == graph.Entrypoint {
				exposing[e.From] = true
			}
		case graph.DependsOn:
			dependsOn[e.From] = append(dependsOn[e.From], e.To)
		}
	}
	stack := make([]string, 0, len(exposing))
	for c := range exposing {
		stack = append(stack, c)
	}
	for len(stack) > 0 {
		from := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, to := range dependsOn[from] {
			if !reached[to] {
				reached[to] = true
				stack = append(stack, to)
			}
		}
	}
	return reached
}

// devOnly reports whether the component is a dependency used only in
// development, which is not reachable in production.
func devOnly(structure *graph.StructureGraph, id string) bool {
	n, ok := structure.Node(id)
	if !ok || n.Kind != graph.Dependency {
		return false
	}
	dev := false
	for _, s := range strings.Split(n.Attrs["scope"], ",") {
		switch strings.TrimSpace(s) {
		case "dev":
			dev = true
		case "prod":
			return false
		}
	}
	return dev
}

// addSteps adds one step per transition and technique, keeping the first
// CWE, CAPEC and tactic (in catalog order) that yields it. It returns the
// CAPEC and ATT&CK techniques the steps use.
func addSteps(g *graph.AttackGraph, findingID string, cwes []string) ([]findings.Technique, error) {
	var used []findings.Technique
	usedSeen := map[findings.Technique]bool{}
	use := func(t findings.Technique) {
		if !usedSeen[t] {
			usedSeen[t] = true
			used = append(used, t)
		}
	}
	added := map[[3]string]bool{}
	for _, cwe := range cwes {
		for _, capec := range methodology.CAPECForCWE(cwe) {
			for _, tech := range methodology.TechniquesForCAPEC(capec.ID) {
				for _, tactic := range tech.Tactics {
					for _, tr := range transitions[tactic] {
						key := [3]string{tr.from, tr.to, tech.ID}
						if added[key] {
							continue
						}
						added[key] = true
						err := g.AddEdge(graph.Edge{From: tr.from, To: tr.to, Kind: graph.AttackStep, Attrs: map[string]string{
							"technique": tech.ID,
							"tactic":    tactic,
							"finding":   findingID,
							"capec":     capec.ID,
						}})
						if err != nil {
							return nil, err
						}
						use(findings.Technique{Framework: findings.CAPEC, ID: capec.ID, Name: capec.Name})
						use(findings.Technique{Framework: findings.ATTACK, ID: tech.ID, Name: tech.Name})
					}
				}
			}
		}
	}
	return used, nil
}

// merge appends the techniques whose framework and ID are not already present.
func merge(have, add []findings.Technique) []findings.Technique {
	seen := map[[2]string]bool{}
	for _, t := range have {
		seen[[2]string{string(t.Framework), strings.ToUpper(t.ID)}] = true
	}
	for _, t := range add {
		key := [2]string{string(t.Framework), strings.ToUpper(t.ID)}
		if !seen[key] {
			seen[key] = true
			have = append(have, t)
		}
	}
	return have
}
