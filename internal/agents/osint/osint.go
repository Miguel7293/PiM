// Package osint finds potential vulnerabilities in dependency versions. A
// version match does not establish that vulnerable code is used or exploitable.
package osint

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/methodology"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

type Lookuper interface {
	Lookup(store.Package, string) ([]store.Vuln, error)
}
type Agent struct{ lookup Lookuper }

func New(lookup Lookuper) *Agent { return &Agent{lookup: lookup} }
func (*Agent) Name() string      { return "osint" }

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func exactVersion(ecosystem, version string) bool {
	if ecosystem == "Go" {
		version = strings.TrimPrefix(version, "v")
	}
	m := versionPattern.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	for _, part := range strings.Split(m[4], ".") {
		if len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "" {
			return false
		}
	}
	return true
}

func (a *Agent) Run(ctx context.Context, scan *orchestrator.Scan) error {
	if scan == nil || scan.Structure == nil || scan.Findings == nil || a == nil || a.lookup == nil {
		return fmt.Errorf("osint: missing scan, structure, findings or lookup")
	}
	for _, node := range scan.Structure.Nodes() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("osint: %w", err)
		}
		if node.Kind != graph.Dependency {
			continue
		}
		ecosystem := ""
		switch node.Attrs["ecosystem"] {
		case "go":
			ecosystem = "Go"
		case "npm":
			ecosystem = "npm"
		}
		gap := func(reason string) error {
			return scan.Findings.AddGap(findings.Gap{ComponentID: node.ID, Agent: a.Name(), Reason: reason})
		}
		if ecosystem == "" {
			if err := gap("unsupported ecosystem"); err != nil {
				return fmt.Errorf("osint: %w", err)
			}
			continue
		}
		version := node.Attrs["version"]
		if !exactVersion(ecosystem, version) {
			if err := gap("version is a range, not an exact version"); err != nil {
				return fmt.Errorf("osint: %w", err)
			}
			continue
		}
		pkg := store.Package{Ecosystem: ecosystem, Name: node.Label}
		vulns, err := a.lookup.Lookup(pkg, version)
		if errors.Is(err, store.ErrNotFound) {
			if err := gap("ecosystem not mirrored"); err != nil {
				return fmt.Errorf("osint: %w", err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("osint: lookup %s %s@%s: %w", ecosystem, node.Label, version, err)
		}
		for _, v := range vulns {
			detail := []string{node.Label + "@" + version}
			for _, key := range []string{"scope", "indirect"} {
				if value, ok := node.Attrs[key]; ok {
					detail = append(detail, key+"="+value)
				}
			}
			source := "go.mod"
			if ecosystem == "npm" {
				source = "package.json"
			}
			if node.Attrs["version_source"] == "lockfile" {
				source = "lockfile"
			}
			f := findings.Finding{ComponentID: node.ID, Ecosystem: ecosystem, Package: node.Label, Version: version, VulnID: v.ID, Aliases: v.Aliases, Summary: v.Summary, Severity: findings.Unknown, Status: findings.Candidate, Agent: a.Name(), Evidence: []findings.Evidence{
				{Kind: findings.Manifest, Source: source, Detail: strings.Join(detail, ", ")},
				{Kind: findings.Advisory, Source: "OSV", Detail: v.ID},
				{Kind: findings.VersionRange, Source: "OSV", Detail: affectedSummary(v.Affected, pkg)},
			}}
			for _, category := range methodology.OWASPForCWE("CWE-1104") {
				if category.ID == "A06" {
					f.Techniques = append(f.Techniques, findings.Technique{Framework: findings.OWASP, ID: category.ID, Name: category.Name})
				}
			}
			seen := map[string]bool{}
			for _, id := range v.DatabaseSpecific.CWEIDs {
				weakness, ok := methodology.CWE(id)
				if !ok || seen[weakness.ID] {
					continue
				}
				seen[weakness.ID] = true
				f.Techniques = append(f.Techniques, findings.Technique{Framework: findings.CWE, ID: weakness.ID, Name: weakness.Name})
				f.Evidence = append(f.Evidence, findings.Evidence{Kind: findings.Advisory, Source: "OSV", Detail: "CWE segun OSV: " + weakness.ID})
			}
			if err := scan.Findings.Add(f); err != nil {
				return fmt.Errorf("osint: add finding for %s: %w", node.ID, err)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("osint: %w", err)
	}
	return nil
}

func affectedSummary(affected []store.Affected, pkg store.Package) string {
	var parts []string
	for _, a := range affected {
		if a.Package != pkg {
			continue
		}
		for _, version := range a.Versions {
			parts = append(parts, "version "+version)
		}
		for _, r := range a.Ranges {
			events := make([]string, 0, len(r.Events))
			for _, event := range r.Events {
				keys := make([]string, 0, len(event))
				for key := range event {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				var fields []string
				for _, key := range keys {
					fields = append(fields, key+" "+event[key])
				}
				events = append(events, strings.Join(fields, ", "))
			}
			description := r.Type
			if r.Repo != "" {
				description += " (" + r.Repo + ")"
			}
			parts = append(parts, description+": "+strings.Join(events, "; "))
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return "No affected ranges or versions provided"
	}
	return strings.Join(parts, "; ")
}
