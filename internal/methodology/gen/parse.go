package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// owaspView is CWE-1344 "Weaknesses in OWASP Top Ten (2021)".
const owaspView = "1344"

// ---- CWE -------------------------------------------------------------------

type cweResult struct {
	source     source
	weaknesses []cweEntry
	owasp      []owaspEntry
}

type xmlMember struct {
	CWEID  string `xml:"CWE_ID,attr"`
	ViewID string `xml:"View_ID,attr"`
}

type xmlWeakness struct {
	ID     string `xml:"ID,attr"`
	Name   string `xml:"Name,attr"`
	Status string `xml:"Status,attr"`
}

// xmlGroup covers both <Category> (CWE schema <= 7) and <Grouping> (schema 8,
// CWE 5.0 onwards), which share the same layout.
type xmlGroup struct {
	ID      string      `xml:"ID,attr"`
	Name    string      `xml:"Name,attr"`
	Members []xmlMember `xml:"Relationships>Has_Member"`
}

type xmlView struct {
	ID      string      `xml:"ID,attr"`
	Members []xmlMember `xml:"Members>Has_Member"`
}

var owaspNameRE = regexp.MustCompile(`\b(A\d{2}):(\d{4}) - (.+)$`)

func parseCWE(r io.Reader) (*cweResult, error) {
	res := &cweResult{source: source{Name: "CWE"}}
	groups := map[string]xmlGroup{}
	var view *xmlView
	sawRoot := false

	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse xml: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Weakness_Catalog":
			sawRoot = true
			res.source.Version = attr(se, "Version")
			res.source.Date = attr(se, "Date")
		case "Weakness":
			var w xmlWeakness
			if err := dec.DecodeElement(&w, &se); err != nil {
				return nil, fmt.Errorf("decode weakness: %w", err)
			}
			if w.Status == "Deprecated" {
				continue
			}
			id, err := normalizeNumericID(w.ID)
			if err != nil {
				return nil, fmt.Errorf("weakness %q: %w", w.ID, err)
			}
			res.weaknesses = append(res.weaknesses, cweEntry{ID: "CWE-" + id, Name: strings.TrimSpace(w.Name)})
		case "Category", "Grouping":
			var g xmlGroup
			if err := dec.DecodeElement(&g, &se); err != nil {
				return nil, fmt.Errorf("decode %s: %w", se.Name.Local, err)
			}
			groups[g.ID] = g
		case "View":
			if attr(se, "ID") != owaspView {
				if err := dec.Skip(); err != nil {
					return nil, fmt.Errorf("skip view: %w", err)
				}
				continue
			}
			var v xmlView
			if err := dec.DecodeElement(&v, &se); err != nil {
				return nil, fmt.Errorf("decode view %s: %w", owaspView, err)
			}
			view = &v
		}
	}
	if !sawRoot {
		return nil, errors.New("missing Weakness_Catalog root")
	}
	if view == nil {
		return nil, fmt.Errorf("view CWE-%s not found", owaspView)
	}

	for _, m := range view.Members {
		g, ok := groups[m.CWEID]
		if !ok {
			return nil, fmt.Errorf("view CWE-%s member %s is not a category", owaspView, m.CWEID)
		}
		match := owaspNameRE.FindStringSubmatch(g.Name)
		if match == nil {
			return nil, fmt.Errorf("category CWE-%s: unexpected name %q", g.ID, g.Name)
		}
		cat := owaspEntry{ID: match[1], Year: match[2], Name: strings.TrimSpace(match[3])}
		for _, gm := range g.Members {
			if gm.ViewID != owaspView {
				continue
			}
			id, err := normalizeNumericID(gm.CWEID)
			if err != nil {
				return nil, fmt.Errorf("category CWE-%s member %q: %w", g.ID, gm.CWEID, err)
			}
			cat.CWEs = append(cat.CWEs, "CWE-"+id)
		}
		res.owasp = append(res.owasp, cat)
	}
	return res, nil
}

// ---- CAPEC -----------------------------------------------------------------

type capecResult struct {
	source   source
	patterns []capecEntry
}

type xmlAttackPattern struct {
	ID         string `xml:"ID,attr"`
	Name       string `xml:"Name,attr"`
	Status     string `xml:"Status,attr"`
	Weaknesses []struct {
		CWEID string `xml:"CWE_ID,attr"`
	} `xml:"Related_Weaknesses>Related_Weakness"`
	Mappings []struct {
		Taxonomy string `xml:"Taxonomy_Name,attr"`
		EntryID  string `xml:"Entry_ID"`
	} `xml:"Taxonomy_Mappings>Taxonomy_Mapping"`
}

func parseCAPEC(r io.Reader) (*capecResult, error) {
	res := &capecResult{source: source{Name: "CAPEC"}}
	sawRoot := false

	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse xml: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Attack_Pattern_Catalog":
			sawRoot = true
			res.source.Version = attr(se, "Version")
			res.source.Date = attr(se, "Date")
		case "Attack_Pattern":
			var ap xmlAttackPattern
			if err := dec.DecodeElement(&ap, &se); err != nil {
				return nil, fmt.Errorf("decode attack pattern: %w", err)
			}
			if ap.Status == "Deprecated" || ap.Status == "Obsolete" {
				continue
			}
			id, err := normalizeNumericID(ap.ID)
			if err != nil {
				return nil, fmt.Errorf("attack pattern %q: %w", ap.ID, err)
			}
			e := capecEntry{ID: "CAPEC-" + id, Name: strings.TrimSpace(ap.Name)}
			for _, w := range ap.Weaknesses {
				cid, err := normalizeNumericID(w.CWEID)
				if err != nil {
					return nil, fmt.Errorf("CAPEC-%s weakness %q: %w", id, w.CWEID, err)
				}
				e.CWEs = append(e.CWEs, "CWE-"+cid)
			}
			for _, m := range ap.Mappings {
				if m.Taxonomy != "ATTACK" {
					continue
				}
				tid, err := normalizeTechniqueID(m.EntryID)
				if err != nil {
					return nil, fmt.Errorf("CAPEC-%s ATT&CK mapping %q: %w", id, m.EntryID, err)
				}
				e.Techniques = append(e.Techniques, tid)
			}
			res.patterns = append(res.patterns, e)
		}
	}
	if !sawRoot {
		return nil, errors.New("missing Attack_Pattern_Catalog root")
	}
	return res, nil
}

// ---- ATT&CK ----------------------------------------------------------------

type attackResult struct {
	source     source
	tactics    []tacticEntry
	techniques []techniqueEntry
}

type stixObject struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Modified   string `json:"modified"`
	Revoked    bool   `json:"revoked"`
	Deprecated bool   `json:"x_mitre_deprecated"`
	Version    string `json:"x_mitre_version"`
	ShortName  string `json:"x_mitre_shortname"`
	ExtRefs    []struct {
		SourceName string `json:"source_name"`
		ExternalID string `json:"external_id"`
	} `json:"external_references"`
	KillChainPhases []struct {
		KillChainName string `json:"kill_chain_name"`
		PhaseName     string `json:"phase_name"`
	} `json:"kill_chain_phases"`
	TacticRefs []string `json:"tactic_refs"`
}

func (o stixObject) attackID() string {
	for _, r := range o.ExtRefs {
		if r.SourceName == "mitre-attack" {
			return r.ExternalID
		}
	}
	return ""
}

func (o stixObject) active() bool { return !o.Revoked && !o.Deprecated }

func parseATTACK(r io.Reader) (*attackResult, error) {
	var bundle struct {
		Type    string       `json:"type"`
		Objects []stixObject `json:"objects"`
	}
	if err := json.NewDecoder(r).Decode(&bundle); err != nil {
		return nil, fmt.Errorf("decode stix bundle: %w", err)
	}
	if bundle.Type != "bundle" {
		return nil, fmt.Errorf("unexpected stix type %q", bundle.Type)
	}

	res := &attackResult{source: source{Name: "ATT&CK Enterprise"}}
	byRef := map[string]stixObject{}
	var matrix *stixObject
	for i, o := range bundle.Objects {
		switch o.Type {
		case "x-mitre-collection":
			res.source.Version = o.Version
			res.source.Date = datePart(o.Modified)
		case "x-mitre-tactic":
			byRef[o.ID] = o
		case "x-mitre-matrix":
			if !o.active() || o.attackID() != "enterprise-attack" {
				continue
			}
			if matrix != nil {
				return nil, errors.New("more than one enterprise-attack matrix")
			}
			matrix = &bundle.Objects[i]
		}
	}
	if matrix == nil {
		return nil, errors.New("enterprise-attack matrix not found")
	}
	if res.source.Version == "" {
		return nil, errors.New("x-mitre-collection (version) not found")
	}

	// Tactic order is the matrix's column order; techniques reference tactics
	// by shortname through kill_chain_phases.
	tacticByShort := map[string]string{}
	order := map[string]int{}
	for i, ref := range matrix.TacticRefs {
		t, ok := byRef[ref]
		if !ok {
			return nil, fmt.Errorf("matrix references unknown tactic %s", ref)
		}
		id := t.attackID()
		if id == "" || t.ShortName == "" {
			return nil, fmt.Errorf("tactic %s lacks external id or shortname", ref)
		}
		res.tactics = append(res.tactics, tacticEntry{ID: id, Name: t.Name, ShortName: t.ShortName})
		tacticByShort[t.ShortName] = id
		order[id] = i
	}

	for _, o := range bundle.Objects {
		if o.Type != "attack-pattern" || !o.active() {
			continue
		}
		id, err := normalizeTechniqueID(o.attackID())
		if err != nil {
			return nil, fmt.Errorf("attack-pattern %s (%q): %w", o.ID, o.Name, err)
		}
		te := techniqueEntry{ID: id, Name: o.Name}
		seen := map[string]bool{}
		for _, p := range o.KillChainPhases {
			if p.KillChainName != "mitre-attack" {
				continue
			}
			tid, ok := tacticByShort[p.PhaseName]
			if !ok {
				return nil, fmt.Errorf("technique %s: unknown tactic %q", id, p.PhaseName)
			}
			if !seen[tid] {
				seen[tid] = true
				te.Tactics = append(te.Tactics, tid)
			}
		}
		sortBy(te.Tactics, func(t string) int { return order[t] })
		res.techniques = append(res.techniques, te)
	}
	return res, nil
}

// ---- helpers ---------------------------------------------------------------

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func normalizeNumericID(s string) (string, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return "", fmt.Errorf("not a numeric id: %w", err)
	}
	return strconv.FormatUint(n, 10), nil
}

var techniqueIDRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// normalizeTechniqueID accepts "T1059.007" or CAPEC's unprefixed "1059.007".
func normalizeTechniqueID(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "T") {
		s = "T" + s
	}
	if !techniqueIDRE.MatchString(s) {
		return "", fmt.Errorf("invalid technique id %q", s)
	}
	return s, nil
}

func datePart(ts string) string {
	if i := strings.IndexByte(ts, 'T'); i > 0 {
		return ts[:i]
	}
	return ts
}
