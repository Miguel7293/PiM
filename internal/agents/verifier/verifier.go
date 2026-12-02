// Package verifier decides whether each finding is backed by evidence. The
// status comes only from deterministic rules; an optional model adds an
// opinion as Model evidence and never changes the status.
package verifier

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

const (
	name = "verifier"
	// modelSource marks evidence produced by a model; rule 1 ignores it.
	modelSource = "model"

	DefaultMaxModelCalls = 20
	DefaultModelTimeout  = 30 * time.Second
)

// Agent verifies findings. Its zero value is not usable; call New.
type Agent struct {
	model         models.Model
	maxModelCalls int
	modelTimeout  time.Duration
}

// Option configures an Agent.
type Option func(*Agent)

// WithMaxModelCalls caps the findings sent to the model in one run. Zero or
// a negative value disables model calls.
func WithMaxModelCalls(n int) Option { return func(a *Agent) { a.maxModelCalls = n } }

// WithModelTimeout bounds each individual model call.
func WithModelTimeout(d time.Duration) Option { return func(a *Agent) { a.modelTimeout = d } }

// New returns a verifier. model may be nil, in which case only rules apply.
func New(model models.Model, opts ...Option) *Agent {
	a := &Agent{model: model, maxModelCalls: DefaultMaxModelCalls, modelTimeout: DefaultModelTimeout}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Name implements orchestrator.Agent.
func (*Agent) Name() string { return name }

var _ orchestrator.Agent = (*Agent)(nil)

// Decision is the outcome of the deterministic rules for one finding.
type Decision struct {
	Status findings.Status
	Reason string
	// Reachability is the evidence to attach, if any.
	Reachability *findings.Evidence
}

// Reasons for each rule outcome.
const (
	ReasonNoStructuredSource = "sin respaldo de una fuente estructurada"
	ReasonDevOnly            = "solo dependencia de desarrollo; no llega a produccion"
	ReasonNodeMissing        = "el nodo del hallazgo no existe en el grafo de estructura"
	ReasonUnreachable        = "ningun componente depende del nodo del hallazgo"
	ReasonSupported          = "aviso y rango de versiones estructurados; alcanzable en produccion"
	ReasonGoDirective        = "version minima declarada en go.mod (directiva go), no necesariamente la usada para compilar; " +
		"el aviso solo aplica si se compila con esa version u otra afectada. " +
		"Fije toolchain en go.mod para un analisis exacto"
)

// Decide applies the rules in order:
//  1. An Advisory and a VersionRange from a non-model source are required.
//  2. The finding's node must be reachable through depends_on edges from a
//     component. Paths that need a dev-only edge do not reach production.
//  3. Otherwise the finding is supported.
//  4. A supported finding whose node takes its version from the go directive
//     is downgraded to candidate: that is only the minimum Go version, and
//     the binary is usually built with a newer toolchain.
func Decide(f findings.Finding, g *graph.StructureGraph) Decision {
	d := decide(f, g)
	if d.Status != findings.Supported {
		return d
	}
	if n, _ := g.Node(f.ComponentID); n.Attrs["version_source"] == "go_directive" {
		detail := ReasonGoDirective
		if d.Reachability != nil {
			detail += "; " + d.Reachability.Detail
		}
		return Decision{Status: findings.Candidate, Reason: ReasonGoDirective, Reachability: &findings.Evidence{
			Kind: findings.Reachability, Source: name, Detail: detail,
		}}
	}
	return d
}

func decide(f findings.Finding, g *graph.StructureGraph) Decision {
	if !hasStructured(f, findings.Advisory) || !hasStructured(f, findings.VersionRange) {
		return Decision{Status: findings.Unsupported, Reason: ReasonNoStructuredSource}
	}
	if g == nil {
		return Decision{Status: findings.Unsupported, Reason: ReasonNodeMissing}
	}
	if _, ok := g.Node(f.ComponentID); !ok {
		return Decision{Status: findings.Unsupported, Reason: ReasonNodeMissing}
	}
	if chain := shortestPath(g, f.ComponentID, false); chain != nil {
		return Decision{Status: findings.Supported, Reason: ReasonSupported, Reachability: &findings.Evidence{
			Kind: findings.Reachability, Source: name, Detail: "produccion: " + strings.Join(chain, " -> "),
		}}
	}
	if chain := shortestPath(g, f.ComponentID, true); chain != nil {
		return Decision{Status: findings.Unsupported, Reason: ReasonDevOnly, Reachability: &findings.Evidence{
			Kind: findings.Reachability, Source: name, Detail: ReasonDevOnly + ": " + strings.Join(chain, " -> "),
		}}
	}
	return Decision{Status: findings.Unsupported, Reason: ReasonUnreachable}
}

func hasStructured(f findings.Finding, kind findings.EvidenceKind) bool {
	for _, e := range f.Evidence {
		if e.Kind == kind && !strings.EqualFold(strings.TrimSpace(e.Source), modelSource) && strings.TrimSpace(e.Source) != "" {
			return true
		}
	}
	return false
}

// devOnly reports whether an edge exists only for development. Recon writes
// scope as a comma-separated list ("prod", "dev", "prod,dev"); a missing scope
// (Go modules) counts as production.
func devOnly(e graph.Edge) bool {
	scope := strings.TrimSpace(e.Attrs["scope"])
	if scope == "" {
		return false
	}
	for _, s := range strings.Split(scope, ",") {
		if s = strings.TrimSpace(s); s != "" && s != "dev" {
			return false
		}
	}
	return true
}

// shortestPath runs a multi-source BFS from every component and returns the
// node IDs from a component to target, or nil. Iteration over sorted nodes
// and edges keeps the chosen chain deterministic.
func shortestPath(g *graph.StructureGraph, target string, allowDev bool) []string {
	next := map[string][]string{}
	for _, e := range g.Edges() {
		if e.Kind != graph.DependsOn || (!allowDev && devOnly(e)) {
			continue
		}
		next[e.From] = append(next[e.From], e.To)
	}
	prev := map[string]string{}
	visited := map[string]bool{}
	var queue []string
	for _, n := range g.Nodes() {
		if n.Kind == graph.Component {
			visited[n.ID] = true
			queue = append(queue, n.ID)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if id == target {
			chain := []string{id}
			for p, ok := prev[id]; ok; p, ok = prev[p] {
				chain = append(chain, p)
			}
			for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
				chain[i], chain[j] = chain[j], chain[i]
			}
			return chain
		}
		for _, to := range next[id] {
			if !visited[to] {
				visited[to] = true
				prev[to] = id
				queue = append(queue, to)
			}
		}
	}
	return nil
}

// Run implements orchestrator.Agent.
func (a *Agent) Run(ctx context.Context, scan *orchestrator.Scan) error {
	if a == nil || scan == nil || scan.Findings == nil {
		return fmt.Errorf("verifier: missing scan or findings")
	}
	calls := 0
	for _, f := range scan.Findings.All() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("verifier: %w", err)
		}
		d := Decide(f, scan.Structure)
		err := scan.Findings.Update(f.ID, func(f *findings.Finding) {
			f.Status = d.Status
			// Drop our previous chain so re-runs reflect the current graph.
			kept := f.Evidence[:0]
			for _, e := range f.Evidence {
				if !(e.Kind == findings.Reachability && e.Source == name) {
					kept = append(kept, e)
				}
			}
			f.Evidence = kept
			if d.Reachability != nil {
				f.Evidence = append(f.Evidence, *d.Reachability)
			}
		})
		if err != nil {
			return fmt.Errorf("verifier: %w", err)
		}
		if !a.wantsOpinion(f, d, calls) {
			continue
		}
		calls++
		if d.Reachability != nil {
			f.Evidence = append(f.Evidence, *d.Reachability)
		}
		ev, err := a.opinion(ctx, f)
		if err != nil {
			return fmt.Errorf("verifier: %w", err)
		}
		if err := scan.Findings.Update(f.ID, func(f *findings.Finding) { f.Evidence = append(f.Evidence, ev) }); err != nil {
			return fmt.Errorf("verifier: %w", err)
		}
	}
	return nil
}

func (a *Agent) wantsOpinion(f findings.Finding, d Decision, calls int) bool {
	if a.model == nil || calls >= a.maxModelCalls || d.Status != findings.Supported {
		return false
	}
	if f.Severity != findings.Critical && f.Severity != findings.High {
		return false
	}
	// One opinion per finding, so repeated verifier runs do not re-ask.
	for _, e := range f.Evidence {
		if e.Kind == findings.Model && e.Source == modelSource {
			return false
		}
	}
	return true
}

// opinion asks the model and always yields evidence; only cancellation of the
// parent context is returned as an error.
func (a *Agent) opinion(ctx context.Context, f findings.Finding) (findings.Evidence, error) {
	prompt := buildPrompt(f)
	known := knownIDs(prompt)
	verdict := Inconclusive
	reason := "respuesta del modelo invalida"
	for attempt := 0; attempt < 2; attempt++ {
		raw, err := a.complete(ctx, prompt)
		if ctx.Err() != nil {
			return findings.Evidence{}, ctx.Err()
		}
		if err != nil {
			// The error text is not recorded: provider errors are generic
			// but nothing guarantees it for every Model implementation.
			reason = "modelo no disponible"
			break
		}
		if invented := unknownIDs(raw, known); len(invented) > 0 {
			reason = "respuesta descartada: menciona identificadores ausentes de la entrada"
			break
		}
		op, err := parseOpinion(raw)
		if err != nil {
			continue
		}
		verdict, reason = op.Verdict, op.Reason
		break
	}
	return findings.Evidence{Kind: findings.Model, Source: modelSource, Detail: string(verdict) + ": " + reason}, nil
}

func (a *Agent) complete(ctx context.Context, prompt string) (string, error) {
	timeout := a.modelTimeout
	if timeout <= 0 {
		timeout = DefaultModelTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type result struct {
		out string
		err error
	}
	// Run the call in a goroutine so a Model that ignores ctx cannot block us.
	done := make(chan result, 1)
	go func() {
		out, err := a.model.Complete(callCtx, prompt)
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-callCtx.Done():
		return "", callCtx.Err()
	}
}

// sortedKeys returns the keys of m in order.
func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
