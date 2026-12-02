// Package prioritize enriches findings from local mirrors. Priority is
// 100 * (0.6 * CVSS/10 + 0.4 * EPSS), with missing CVSS treated as 0.5;
// KEV raises it to at least 95. The result is rounded to one decimal.
package prioritize

import (
	"context"
	"fmt"
	"math"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/methodology"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

type Sources interface {
	NVD(string) (store.NVDRecord, bool, error)
	EPSS(string) (store.EPSSScore, bool, error)
	KEV(string) (store.KEVEntry, bool, error)
}
type Agent struct{ src Sources }

func New(src Sources) *Agent { return &Agent{src: src} }
func (*Agent) Name() string  { return "prioritize" }

func priority(cvss *float64, epss float64, kev bool) float64 {
	base := 0.5
	if cvss != nil {
		base = *cvss / 10
	}
	p := 100 * (0.6*base + 0.4*epss)
	if kev && p < 95 {
		p = 95
	}
	return math.Round(p*10) / 10
}

func (a *Agent) Run(ctx context.Context, scan *orchestrator.Scan) error {
	if scan == nil || scan.Findings == nil || a.src == nil {
		return fmt.Errorf("prioritize: missing scan, findings or sources")
	}
	for _, f := range scan.Findings.All() {
		if err := ctx.Err(); err != nil {
			return err
		}
		id, err := store.NormalizeCVE(f.VulnID)
		if err != nil {
			for _, alias := range f.Aliases {
				if id, err = store.NormalizeCVE(alias); err == nil {
					break
				}
			}
		}
		if err != nil {
			continue
		}
		n, hasNVD, err := a.src.NVD(id)
		if err != nil {
			return fmt.Errorf("NVD %s: %w", id, err)
		}
		e, hasEPSS, err := a.src.EPSS(id)
		if err != nil {
			return fmt.Errorf("EPSS %s: %w", id, err)
		}
		k, hasKEV, err := a.src.KEV(id)
		if err != nil {
			return fmt.Errorf("KEV %s: %w", id, err)
		}
		err = scan.Findings.Update(f.ID, func(f *findings.Finding) {
			f.Score = findings.Score{}
			f.Severity = findings.Unknown
			var cvss *float64
			if hasNVD {
				cvss = n.CVSS3Score
				vector := n.CVSS3Vector
				if cvss == nil {
					cvss = n.CVSS4Score
					vector = n.CVSS4Vector
				}
				if cvss != nil {
					f.Score.CVSS = *cvss
					f.Score.CVSSVector = vector
					f.Severity = findings.SeverityFromCVSS(*cvss)
					f.Evidence = append(f.Evidence, findings.Evidence{Kind: findings.Advisory, Source: "NVD", Detail: fmt.Sprintf("CVSS %.1f; vector %s", *cvss, vector), Location: "https://nvd.nist.gov/vuln/detail/" + id})
				}
				seenOWASP := make(map[string]bool)
				for _, technique := range f.Techniques {
					if technique.Framework == findings.OWASP {
						seenOWASP[technique.ID] = true
					}
				}
				for _, cwe := range n.CWEIDs {
					weakness, _ := methodology.CWE(cwe)
					f.Techniques = append(f.Techniques, findings.Technique{Framework: findings.CWE, ID: cwe, Name: weakness.Name})
					for _, category := range methodology.OWASPForCWE(cwe) {
						if !seenOWASP[category.ID] {
							f.Techniques = append(f.Techniques, findings.Technique{Framework: findings.OWASP, ID: category.ID, Name: category.Name})
							seenOWASP[category.ID] = true
						}
					}
				}
			}
			if hasEPSS {
				f.Score.EPSS = e.Score
				f.Evidence = append(f.Evidence, findings.Evidence{Kind: findings.Advisory, Source: "EPSS", Detail: fmt.Sprintf("probability %g; date %s", e.Score, e.ScoreDate), Location: "https://www.first.org/epss/"})
			}
			if hasKEV {
				f.Score.KEV = true
				f.Evidence = append(f.Evidence, findings.Evidence{Kind: findings.Advisory, Source: "CISA KEV", Detail: fmt.Sprintf("date added %s; known ransomware %t", k.DateAdded, k.KnownRansomware), Location: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
			}
			f.Score.Priority = priority(cvss, f.Score.EPSS, hasKEV)
		})
		if err != nil {
			return fmt.Errorf("update %s: %w", id, err)
		}
	}
	return nil
}
