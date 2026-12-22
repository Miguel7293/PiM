package scanrun

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

// promptRecorder is a model that keeps what it is sent.
type promptRecorder struct {
	mu      sync.Mutex
	prompts []string
}

func (*promptRecorder) Name() string { return "recorder" }

func (r *promptRecorder) Complete(_ context.Context, prompt string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prompts = append(r.prompts, prompt)
	return `{"verdict":"likely","reason":"x"}`, nil
}

// The usage is informative: it changes nothing else, and no model sees it.
func TestUsageChangesNothingElse(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.ReplaceOSV(ctx, "npm", func(emit func(store.Vuln) error) error {
		v := store.Vuln{ID: "OSV-TEST-1", Aliases: []string{"CVE-2025-1234"},
			Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "example"}, Versions: []string{"1.0.0"}}}}
		// Weaknesses with attack paths.
		v.DatabaseSpecific.CWEIDs = []string{"CWE-287", "CWE-494", "CWE-400"}
		return emit(v)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, func(emit func(store.KEVEntry) error) error {
		return emit(store.KEVEntry{CVEID: "CVE-2025-1234"})
	}); err != nil {
		t.Fatal(err)
	}
	dir := npmProject(t)
	if err := os.WriteFile(filepath.Join(dir, "secretfile.js"), []byte(strings.Repeat("\n", 7776)+"require('example').secretMember()"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(opts ...Option) (findings.Usage, string, []string) {
		t.Helper()
		scan := &orchestrator.Scan{ID: "s", Target: dir, StartedAt: time.Unix(0, 0), Findings: &findings.Set{}}
		// The verifier only asks about serious findings.
		model := &promptRecorder{}
		pipeline := Pipeline(s, model, opts...)
		pipeline.Collectors = append(pipeline.Collectors, raiseSeverity{})
		if err := orchestrator.RunSequential(ctx, scan, nil, reconAgent{}); err != nil {
			t.Fatal(err)
		}
		if err := pipeline.Run(ctx, scan, nil); err != nil {
			t.Fatal(err)
		}
		all := scan.Findings.All()
		if len(all) != 1 || all[0].Usage == nil || len(scan.Paths) == 0 {
			t.Fatalf("findings %+v, paths %v", all, scan.Paths)
		}
		usage := *all[0].Usage
		if err := scan.Findings.Update(all[0].ID, func(f *findings.Finding) { f.Usage = nil }); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(scan)
		if err != nil {
			t.Fatal(err)
		}
		return usage, string(data), model.prompts
	}

	used, with, prompts := run()
	if used.State != findings.PackageUsed || len(used.Locations) != 1 || used.Locations[0].Line != 7777 {
		t.Errorf("usage = %+v", used)
	}
	disabled, without, plainPrompts := run(WithoutSource())
	if disabled.State != findings.UsageUnknown || disabled.Reason != "source_disabled" {
		t.Errorf("usage without source = %+v", disabled)
	}
	if with != without {
		t.Errorf("the usage changed the scan:\n%s\n%s", with, without)
	}
	if len(prompts) != 1 || len(plainPrompts) != 1 || prompts[0] != plainPrompts[0] {
		t.Fatalf("prompts: %q\n%q", prompts, plainPrompts)
	}
	for _, private := range []string{"secret", "7777", "package_used", "usage", dir} {
		if strings.Contains(prompts[0], private) {
			t.Errorf("the prompt has %q:\n%s", private, prompts[0])
		}
	}
}

type raiseSeverity struct{}

func (raiseSeverity) Name() string { return "raise" }

func (raiseSeverity) Run(_ context.Context, s *orchestrator.Scan) error {
	for _, f := range s.Findings.All() {
		if err := s.Findings.Update(f.ID, func(f *findings.Finding) { f.Severity = findings.Critical }); err != nil {
			return err
		}
	}
	return nil
}
