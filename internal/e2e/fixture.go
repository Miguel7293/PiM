// Package e2e contains the offline Juice Shop mirror fixture format.
package e2e

import "github.com/Miguel7293/PiM/internal/store"

type Mirror struct {
	OSV      []store.Vuln      `json:"osv"`
	NVD      []store.NVDRecord `json:"nvd"`
	KEV      []store.KEVEntry  `json:"kev"`
	EPSS     []store.EPSSScore `json:"epss"`
	EPSSDate string            `json:"epss_date"`
	Runs     []Run             `json:"runs"`
}
type Run struct {
	Source    string `json:"source"`
	Ecosystem string `json:"ecosystem"`
	FetchedAt string `json:"fetched_at"`
}
