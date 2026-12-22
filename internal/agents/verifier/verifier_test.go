package verifier

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

const (
	app    = "component:npm:app"
	direct = "dependency:npm:direct@1.0.0"
	trans  = "dependency:npm:trans@2.0.0"
	deep   = "dependency:npm:deep@3.0.0"
	devdep = "dependency:npm:jest@29.0.0"
	devsub = "dependency:npm:devsub@1.0.0"
	orphan = "dependency:npm:orphan@1.0.0"
	gomod  = "component:go:example.com/svc"
	godep  = "dependency:go:golang.org/x/net@v0.1.0"
)

// structure: app -> direct -> trans -> deep (prod), app -> jest -> devsub (dev),
// devsub -> trans as well (prod chain wins), orphan with no parents, and a Go
// component whose edges carry no scope.
func structure(t *testing.T) *graph.StructureGraph {
	t.Helper()
	g := &graph.StructureGraph{}
	for _, n := range []graph.Node{
		{ID: app, Kind: graph.Component, Label: "app"},
		{ID: direct, Kind: graph.Dependency, Label: "direct"},
		{ID: trans, Kind: graph.Dependency, Label: "trans"},
		{ID: deep, Kind: graph.Dependency, Label: "deep"},
		{ID: devdep, Kind: graph.Dependency, Label: "jest"},
		{ID: devsub, Kind: graph.Dependency, Label: "devsub"},
		{ID: orphan, Kind: graph.Dependency, Label: "orphan"},
		{ID: gomod, Kind: graph.Component, Label: "example.com/svc"},
		{ID: godep, Kind: graph.Dependency, Label: "golang.org/x/net"},
	} {
		if err := g.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	edge := func(from, to, scope string) graph.Edge {
		e := graph.Edge{From: from, To: to, Kind: graph.DependsOn}
		if scope != "" {
			e.Attrs = map[string]string{"scope": scope}
		}
		return e
	}
	for _, e := range []graph.Edge{
		edge(devsub, trans, "prod,dev"),
		edge(app, direct, "prod"),
		edge(direct, trans, "prod,dev"),
		edge(trans, deep, "prod"),
		edge(app, devdep, "dev"),
		edge(devdep, devsub, "dev"),
		edge(gomod, godep, ""),
	} {
		if err := g.AddEdge(e); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func finding(node string, sev findings.Severity, ev ...findings.Evidence) findings.Finding {
	if ev == nil {
		ev = []findings.Evidence{
			{Kind: findings.Manifest, Source: "lockfile", Detail: "pkg@1.0.0, scope=prod"},
			{Kind: findings.Advisory, Source: "OSV", Detail: "GHSA-aaaa-bbbb-cccc"},
			{Kind: findings.VersionRange, Source: "OSV", Detail: "SEMVER: introduced 0; fixed 9.0.0"},
		}
	}
	return findings.Finding{ComponentID: node, Ecosystem: "npm", Package: "pkg", Version: "1.0.0",
		VulnID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-1234"}, Summary: "Prototype pollution",
		Severity: sev, Status: findings.Candidate, Agent: "osint", Evidence: ev}
}

func TestDecide(t *testing.T) {
	g := structure(t)
	advisory := findings.Evidence{Kind: findings.Advisory, Source: "OSV", Detail: "GHSA-aaaa-bbbb-cccc"}
	versions := findings.Evidence{Kind: findings.VersionRange, Source: "OSV", Detail: "introduced 0"}
	tests := []struct {
		name   string
		f      findings.Finding
		status findings.Status
		reason string
		chain  string
	}{
		{"no advisory", finding(direct, findings.High, versions), findings.Unsupported, ReasonNoStructuredSource, ""},
		{"no version range", finding(direct, findings.High, advisory), findings.Unsupported, ReasonNoStructuredSource, ""},
		{"model-only sources", finding(direct, findings.High,
			findings.Evidence{Kind: findings.Advisory, Source: "model", Detail: "x"},
			findings.Evidence{Kind: findings.VersionRange, Source: "Model", Detail: "x"}), findings.Unsupported, ReasonNoStructuredSource, ""},
		{"dev only", finding(devsub, findings.High), findings.Unsupported, ReasonDevOnly, app + " -> " + devdep + " -> " + devsub},
		{"production direct", finding(direct, findings.High), findings.Supported, ReasonSupported, app + " -> " + direct},
		{"production transitive", finding(deep, findings.High), findings.Supported, ReasonSupported, app + " -> " + direct + " -> " + trans + " -> " + deep},
		{"prod and dev paths", finding(trans, findings.High), findings.Supported, ReasonSupported, app + " -> " + direct + " -> " + trans},
		{"no scope is production", finding(godep, findings.High), findings.Supported, ReasonSupported, gomod + " -> " + godep},
		{"missing node", finding("dependency:npm:ghost@1.0.0", findings.High), findings.Unsupported, ReasonNodeMissing, ""},
		{"unreachable node", finding(orphan, findings.High), findings.Unsupported, ReasonUnreachable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Decide(tt.f, g)
			if d.Status != tt.status || d.Reason != tt.reason {
				t.Fatalf("got %s (%s), want %s (%s)", d.Status, d.Reason, tt.status, tt.reason)
			}
			if tt.chain == "" {
				if d.Reachability != nil {
					t.Fatalf("unexpected reachability %+v", d.Reachability)
				}
				return
			}
			if d.Reachability == nil || d.Reachability.Kind != findings.Reachability || !strings.HasSuffix(d.Reachability.Detail, ": "+tt.chain) {
				t.Fatalf("reachability %+v, want chain %q", d.Reachability, tt.chain)
			}
		})
	}
	if d := Decide(finding(direct, findings.High), nil); d.Status != findings.Unsupported {
		t.Fatalf("nil graph: %+v", d)
	}
}

// recorder is a Model that answers from a script and records prompts.
type recorder struct {
	mu        sync.Mutex
	responses []string
	err       error
	block     bool
	prompts   []string
}

func (r *recorder) Complete(ctx context.Context, prompt string) (string, error) {
	r.mu.Lock()
	r.prompts = append(r.prompts, prompt)
	i := len(r.prompts) - 1
	r.mu.Unlock()
	if r.block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if r.err != nil {
		return "", r.err
	}
	if i < len(r.responses) {
		return r.responses[i], nil
	}
	return r.responses[len(r.responses)-1], nil
}

func (r *recorder) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.prompts)
}

func newScan(t *testing.T, fs ...findings.Finding) *orchestrator.Scan {
	t.Helper()
	s := &orchestrator.Scan{Structure: structure(t), Findings: &findings.Set{}}
	for _, f := range fs {
		if err := s.Findings.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func only(t *testing.T, s *orchestrator.Scan) findings.Finding {
	t.Helper()
	all := s.Findings.All()
	if len(all) != 1 {
		t.Fatalf("want 1 finding, got %d", len(all))
	}
	return all[0]
}

func modelEvidence(f findings.Finding) []findings.Evidence {
	var out []findings.Evidence
	for _, e := range f.Evidence {
		if e.Kind == findings.Model {
			out = append(out, e)
		}
	}
	return out
}

func TestRunAppliesRulesWithoutModel(t *testing.T) {
	s := newScan(t, finding(deep, findings.Critical), finding(devsub, findings.Critical))
	a := New(nil)
	if a.Name() != "verifier" {
		t.Fatal(a.Name())
	}
	if err := orchestrator.RunSequential(context.Background(), s, nil, a); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.Findings.All() {
		want := findings.Supported
		if f.ComponentID == devsub {
			want = findings.Unsupported
		}
		if f.Status != want {
			t.Fatalf("%s: status %s, want %s", f.ComponentID, f.Status, want)
		}
		if len(modelEvidence(f)) != 0 {
			t.Fatalf("model evidence without model: %+v", f.Evidence)
		}
		var chains int
		for _, e := range f.Evidence {
			if e.Kind == findings.Reachability {
				chains++
			}
		}
		if chains != 1 {
			t.Fatalf("%s: %d reachability entries", f.ComponentID, chains)
		}
	}
	// Re-running must not stack reachability evidence.
	if err := a.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.Findings.All() {
		if len(f.Evidence) != 4 {
			t.Fatalf("re-run changed evidence: %+v", f.Evidence)
		}
	}
}

func TestModelOpinion(t *testing.T) {
	tests := []struct {
		name      string
		model     *recorder
		calls     int
		verdict   string
		forbidden string
	}{
		{"valid verdict", &recorder{responses: []string{`{"verdict":"likely","reason":"The vulnerable function is in the production path."}`}}, 1, "likely: The vulnerable function", ""},
		{"valid with known alias", &recorder{responses: []string{`{"verdict":"unlikely","reason":"CVE-2024-1234 needs a server option."}`}}, 1, "unlikely: CVE-2024-1234", ""},
		{"not json then valid", &recorder{responses: []string{"Sure! It is likely.", `{"verdict":"unlikely","reason":"ok"}`}}, 2, "unlikely: ok", ""},
		{"invalid twice", &recorder{responses: []string{"not json"}}, 2, "inconclusive:", ""},
		{"unknown verdict", &recorder{responses: []string{`{"verdict":"yes","reason":"x"}`}}, 2, "inconclusive:", ""},
		{"extra field", &recorder{responses: []string{`{"verdict":"likely","reason":"x","cve":"none"}`}}, 2, "inconclusive:", ""},
		{"trailing data", &recorder{responses: []string{`{"verdict":"likely","reason":"x"} {}`}}, 2, "inconclusive:", ""},
		{"empty response", &recorder{responses: []string{""}}, 2, "inconclusive:", ""},
		{"empty reason", &recorder{responses: []string{`{"verdict":"likely","reason":"  "}`}}, 2, "inconclusive:", ""},
		{"invented id", &recorder{responses: []string{`{"verdict":"likely","reason":"Same as CVE-2023-9999 and CWE-79."}`}}, 1, "inconclusive: respuesta descartada", "CVE-2023-9999"},
		{"invented id in invalid json", &recorder{responses: []string{`GHSA-zzzz-zzzz-zzzz`}}, 1, "inconclusive: respuesta descartada", "GHSA-zzzz"},
		{"model error", &recorder{err: errors.New("boom secret-key-123")}, 1, "inconclusive: modelo no disponible", "secret-key-123"},
		{"timeout", &recorder{block: true}, 1, "inconclusive: modelo no disponible", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScan(t, finding(deep, findings.High))
			a := New(tt.model, WithModelTimeout(20*time.Millisecond))
			if err := a.Run(context.Background(), s); err != nil {
				t.Fatalf("agent failed: %v", err)
			}
			f := only(t, s)
			if f.Status != findings.Supported {
				t.Fatalf("status changed to %s", f.Status)
			}
			if got := tt.model.calls(); got != tt.calls {
				t.Fatalf("calls = %d, want %d", got, tt.calls)
			}
			ev := modelEvidence(f)
			if len(ev) != 1 || ev[0].Source != "model" || !strings.HasPrefix(ev[0].Detail, tt.verdict) {
				t.Fatalf("model evidence %+v, want prefix %q", ev, tt.verdict)
			}
			if tt.forbidden != "" && strings.Contains(ev[0].Detail, tt.forbidden) {
				t.Fatalf("evidence leaks %q: %q", tt.forbidden, ev[0].Detail)
			}
			// A second run neither asks again nor changes anything.
			if err := a.Run(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if got := tt.model.calls(); got != tt.calls {
				t.Fatalf("re-run called the model again: %d", got)
			}
		})
	}
}

func TestModelNeverChangesStatus(t *testing.T) {
	m := &recorder{responses: []string{`{"verdict":"unlikely","reason":"not exploitable"}`}}
	s := newScan(t, finding(trans, findings.Critical))
	if err := New(m).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if f := only(t, s); f.Status != findings.Supported {
		t.Fatalf("status = %s", f.Status)
	}
}

func TestModelSelection(t *testing.T) {
	m := &recorder{responses: []string{`{"verdict":"likely","reason":"x"}`}}
	s := newScan(t,
		finding(deep, findings.Medium),     // supported, too low
		finding(devsub, findings.Critical), // unsupported
		finding(direct, findings.Critical),
		finding(trans, findings.High),
		finding(godep, findings.High),
	)
	if err := New(m, WithMaxModelCalls(2)).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if m.calls() != 2 {
		t.Fatalf("calls = %d, want limit 2", m.calls())
	}
	opinions := 0
	for _, f := range s.Findings.All() {
		n := len(modelEvidence(f))
		if (f.ComponentID == deep || f.ComponentID == devsub) && n != 0 {
			t.Fatalf("%s got an opinion", f.ComponentID)
		}
		opinions += n
	}
	if opinions != 2 {
		t.Fatalf("opinions = %d", opinions)
	}

	zero := &recorder{responses: []string{`{"verdict":"likely","reason":"x"}`}}
	if err := New(zero, WithMaxModelCalls(0)).Run(context.Background(), newScan(t, finding(deep, findings.High))); err != nil {
		t.Fatal(err)
	}
	if zero.calls() != 0 {
		t.Fatal("limit 0 still called the model")
	}
}

func TestFakeModel(t *testing.T) {
	s := newScan(t, finding(deep, findings.High))
	if err := New(models.FakeModel{Response: `{"verdict":"likely","reason":"reachable"}`}).Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if ev := modelEvidence(only(t, s)); len(ev) != 1 || ev[0].Detail != "likely: reachable" {
		t.Fatalf("%+v", ev)
	}
	s = newScan(t, finding(deep, findings.High))
	if err := New(models.FakeModel{Err: context.DeadlineExceeded}).Run(context.Background(), s); err != nil {
		t.Fatalf("model error failed the agent: %v", err)
	}
}

func TestParentCancellationStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := New(nil).Run(ctx, newScan(t, finding(deep, findings.High))); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunRejectsMissingScan(t *testing.T) {
	if err := New(nil).Run(context.Background(), nil); err == nil {
		t.Fatal("nil scan accepted")
	}
	if err := New(nil).Run(context.Background(), &orchestrator.Scan{}); err == nil {
		t.Fatal("nil findings accepted")
	}
}

func TestPromptHasNoPathsOrFileContent(t *testing.T) {
	f := finding(deep, findings.High,
		findings.Evidence{Kind: findings.Manifest, Source: "lockfile", Detail: "deep@3.0.0 at C:\\Users\\alice\\proj\\package-lock.json", Location: "C:\\Users\\alice\\proj\\package-lock.json:12"},
		findings.Evidence{Kind: findings.Manifest, Source: "go.mod", Detail: "path=/home/alice/svc/go.mod", Location: "/home/alice/svc/go.mod"},
		findings.Evidence{Kind: findings.Advisory, Source: "OSV", Detail: "GHSA-aaaa-bbbb-cccc see (https://github.com/org/repo)"},
		findings.Evidence{Kind: findings.VersionRange, Source: "OSV", Detail: "introduced 0\nfixed 9.0.0 \\\\server\\share\\x"},
	)
	f.Package = "@scope/deep"
	m := &recorder{responses: []string{`{"verdict":"likely","reason":"x"}`}}
	if err := New(m).Run(context.Background(), newScan(t, f)); err != nil {
		t.Fatal(err)
	}
	if m.calls() != 1 {
		t.Fatalf("calls = %d", m.calls())
	}
	p := m.prompts[0]
	for _, bad := range []string{"C:\\", "alice", "/home", "\\\\server", "package-lock.json:12", ":12"} {
		if strings.Contains(p, bad) {
			t.Fatalf("prompt contains %q:\n%s", bad, p)
		}
	}
	for _, want := range []string{"@scope/deep", "GHSA-aaaa-bbbb-cccc", "CVE-2024-1234", "https://github.com/org/repo", "Prototype pollution", app + " -> " + direct + " -> " + trans + " -> " + deep} {
		if !strings.Contains(p, want) {
			t.Fatalf("prompt lacks %q:\n%s", want, p)
		}
	}
}

func TestUsageStaysOutOfPromptAndStatus(t *testing.T) {
	verify := func(u *findings.Usage) (string, findings.Finding) {
		t.Helper()
		f := finding(deep, findings.High)
		f.Usage = u
		m := &recorder{responses: []string{`{"verdict":"likely","reason":"x"}`}}
		s := newScan(t, f)
		if err := New(m).Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if m.calls() != 1 {
			t.Fatalf("calls = %d", m.calls())
		}
		return m.prompts[0], only(t, s)
	}
	basePrompt, base := verify(nil)
	locations := []findings.UsageLocation{{File: "src/secretfile.js", Line: 48213}}
	for _, u := range []findings.Usage{
		{State: findings.FunctionUsed, Function: "secretFunction", Locations: locations},
		{State: findings.PackageUsed, Locations: locations},
		{State: findings.ViaDependency, Via: "secretvia", Locations: locations},
		{State: findings.NotFound, Function: "secretFunction"},
		{State: findings.UsageUnknown, Reason: "secret_reason"},
	} {
		prompt, got := verify(&u)
		for _, bad := range []string{"secret", "48213"} {
			if strings.Contains(prompt, bad) {
				t.Errorf("%s: prompt contains %q:\n%s", u.State, bad, prompt)
			}
		}
		if prompt != basePrompt {
			t.Errorf("%s: usage changed the prompt:\n%s", u.State, prompt)
		}
		if got.Status != base.Status {
			t.Errorf("%s: status = %s, want %s", u.State, got.Status, base.Status)
		}
		if got.Usage == nil || got.Usage.State != u.State {
			t.Errorf("%s: verifier lost usage: %+v", u.State, got.Usage)
		}
	}
}

func TestValidationStaysOutOfPromptAndStatus(t *testing.T) {
	verify := func(v *findings.Validation) (string, findings.Finding) {
		t.Helper()
		f := finding(deep, findings.High)
		f.Validation = v
		m := &recorder{responses: []string{`{"verdict":"likely","reason":"x"}`}}
		s := newScan(t, f)
		if err := New(m).Run(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if m.calls() != 1 {
			t.Fatalf("calls = %d", m.calls())
		}
		return m.prompts[0], only(t, s)
	}
	basePrompt, base := verify(nil)
	at := time.Date(2031, 7, 9, 1, 2, 3, 0, time.UTC)
	for _, result := range []findings.ValidationResult{findings.Confirmed, findings.Refuted, findings.Inconclusive} {
		v := findings.Validation{Result: result, Reason: "secret_reason", Check: "secret-check",
			ImageDigest: "sha256:" + strings.Repeat("5ec4e7ab", 8), AuthorizedBy: "secret-person", At: &at, Detail: "secret detail 418"}
		prompt, got := verify(&v)
		for _, bad := range []string{"secret", "sha256", "5ec4e7ab", "418", "2031"} {
			if strings.Contains(prompt, bad) {
				t.Errorf("%s: prompt contains %q:\n%s", result, bad, prompt)
			}
		}
		if prompt != basePrompt {
			t.Errorf("%s: validation changed the prompt:\n%s", result, prompt)
		}
		if got.Status != base.Status {
			t.Errorf("%s: status = %s, want %s", result, got.Status, base.Status)
		}
		if !reflect.DeepEqual(got.Validation, &v) {
			t.Errorf("%s: verifier changed validation: %+v", result, got.Validation)
		}
	}
}

func TestUnknownIDs(t *testing.T) {
	known := knownIDs("GHSA-aaaa-bbbb-cccc, cve-2024-1234, GO-2024-0001")
	got := unknownIDs("CVE-2024-1234 ghsa-aaaa-bbbb-cccc go-2024-0001 CWE-79 RUSTSEC-2020-0001 PYSEC-2021-12", known)
	want := []string{"CWE-79", "PYSEC-2021-12", "RUSTSEC-2020-0001"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}
