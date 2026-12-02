package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The types below define data.json. The methodology package decodes the same
// layout with unknown fields disallowed, so drift between the two fails its
// tests.

type dataset struct {
	Sources    []source         `json:"sources"`
	OWASP      []owaspEntry     `json:"owasp"`
	CWEs       []cweEntry       `json:"cwes"`
	CAPECs     []capecEntry     `json:"capecs"`
	Tactics    []tacticEntry    `json:"tactics"`
	Techniques []techniqueEntry `json:"techniques"`
}

type source struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Date    string `json:"date"`
	URL     string `json:"url"`
}

type owaspEntry struct {
	ID   string   `json:"id"`
	Year string   `json:"year"`
	Name string   `json:"name"`
	CWEs []string `json:"cwes"`
}

type cweEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type capecEntry struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	CWEs       []string `json:"cwes,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
}

type tacticEntry struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ShortName string `json:"shortname"`
}

type techniqueEntry struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

// assemble merges the three sources into a deterministic dataset. CAPEC
// mappings to ATT&CK techniques that are not in the active catalog (revoked
// or deprecated) are dropped and reported, never remapped.
func assemble(cwe *cweResult, capec *capecResult, attack *attackResult, logw io.Writer) *dataset {
	ds := &dataset{
		Sources: []source{cwe.source, capec.source, attack.source},
		Tactics: attack.tactics,
	}

	ds.CWEs = slices.Clone(cwe.weaknesses)
	slices.SortFunc(ds.CWEs, func(a, b cweEntry) int { return cmpNumericID(a.ID, b.ID) })

	for _, o := range cwe.owasp {
		o.CWEs = sortedNumericIDs(o.CWEs)
		ds.OWASP = append(ds.OWASP, o)
	}
	slices.SortFunc(ds.OWASP, func(a, b owaspEntry) int {
		return cmp.Or(cmp.Compare(a.Year, b.Year), cmp.Compare(a.ID, b.ID))
	})

	ds.Techniques = slices.Clone(attack.techniques)
	slices.SortFunc(ds.Techniques, func(a, b techniqueEntry) int { return cmp.Compare(a.ID, b.ID) })
	known := map[string]bool{}
	for _, t := range ds.Techniques {
		known[t.ID] = true
	}

	var dropped []string
	for _, p := range capec.patterns {
		p.CWEs = sortedNumericIDs(p.CWEs)
		var techs []string
		for _, t := range p.Techniques {
			if known[t] {
				techs = append(techs, t)
			} else {
				dropped = append(dropped, p.ID+"→"+t)
			}
		}
		slices.Sort(techs)
		p.Techniques = slices.Compact(techs)
		ds.CAPECs = append(ds.CAPECs, p)
	}
	slices.SortFunc(ds.CAPECs, func(a, b capecEntry) int { return cmpNumericID(a.ID, b.ID) })

	if len(dropped) > 0 {
		slices.Sort(dropped)
		fmt.Fprintf(logw, "dropped %d CAPEC→ATT&CK mappings to inactive techniques: %s\n",
			len(dropped), strings.Join(dropped, ", "))
	}
	return ds
}

func sortedNumericIDs(ids []string) []string {
	out := slices.Clone(ids)
	slices.SortFunc(out, cmpNumericID)
	return slices.Compact(out)
}

// cmpNumericID orders "CWE-79" before "CWE-120" by the number after the dash.
func cmpNumericID(a, b string) int {
	return cmp.Or(cmp.Compare(numericSuffix(a), numericSuffix(b)), cmp.Compare(a, b))
}

func numericSuffix(id string) uint64 {
	n, _ := strconv.ParseUint(id[strings.LastIndexByte(id, '-')+1:], 10, 64)
	return n
}

func sortBy(s []string, key func(string) int) {
	slices.SortStableFunc(s, func(a, b string) int { return cmp.Compare(key(a), key(b)) })
}
