// Package methodology maps weaknesses to the methodologies findings are
// reported against: CWE, the OWASP Top Ten (via CWE-1344), CAPEC attack
// patterns and MITRE ATT&CK Enterprise techniques and tactics.
//
// The catalogs are embedded from data.json, produced by ./gen, so lookups
// never touch the network. All functions are safe for concurrent use and
// return fresh, sorted slices the caller may modify.
package methodology

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:generate go run ./gen -out data.json

//go:embed data.json
var embedded []byte

// Weakness is a CWE entry.
type Weakness struct {
	ID   string // "CWE-79"
	Name string
}

// OWASPCategory is an OWASP Top Ten category.
type OWASPCategory struct {
	ID   string // "A03"
	Year string // "2021"
	Name string // "Injection"
}

// AttackPattern is a CAPEC entry.
type AttackPattern struct {
	ID   string // "CAPEC-66"
	Name string
}

// Technique is an ATT&CK technique or sub-technique.
type Technique struct {
	ID      string // "T1059" or "T1059.007"
	Name    string
	Tactics []string // tactic IDs ("TA0002"), in matrix order
}

// Tactic is an ATT&CK tactic (a column of the Enterprise matrix).
type Tactic struct {
	ID        string // "TA0001"
	Name      string
	ShortName string // "initial-access"
}

// Source describes the release of an upstream catalog the data came from.
type Source struct {
	Name    string
	Version string
	Date    string
	URL     string
}

// CWE returns the weakness with the given id ("CWE-79" or "79").
func CWE(id string) (Weakness, bool) {
	key, ok := normalizeNumeric(id, "CWE-")
	if !ok {
		return Weakness{}, false
	}
	w, ok := load().cwes[key]
	return w, ok
}

// OWASPForCWE returns the OWASP Top Ten categories the weakness belongs to.
func OWASPForCWE(cwe string) []OWASPCategory {
	key, ok := normalizeNumeric(cwe, "CWE-")
	if !ok {
		return nil
	}
	return slices.Clone(load().owaspByCWE[key])
}

// CAPECForCWE returns the attack patterns that list the weakness as related.
func CAPECForCWE(cwe string) []AttackPattern {
	key, ok := normalizeNumeric(cwe, "CWE-")
	if !ok {
		return nil
	}
	return slices.Clone(load().capecByCWE[key])
}

// TechniquesForCAPEC returns the ATT&CK techniques CAPEC maps the pattern to
// ("CAPEC-66" or "66").
func TechniquesForCAPEC(capec string) []Technique {
	key, ok := normalizeNumeric(capec, "CAPEC-")
	if !ok {
		return nil
	}
	c := load()
	return c.techniquesFor(c.techByCAPEC[key])
}

// TechniquesForCWE returns the ATT&CK techniques reachable from the weakness
// through its CAPEC attack patterns.
func TechniquesForCWE(cwe string) []Technique {
	key, ok := normalizeNumeric(cwe, "CWE-")
	if !ok {
		return nil
	}
	c := load()
	var ids []string
	for _, p := range c.capecByCWE[key] {
		ids = append(ids, c.techByCAPEC[p.ID]...)
	}
	slices.Sort(ids)
	return c.techniquesFor(slices.Compact(ids))
}

// TechniqueByID returns the technique with the given id ("T1059.007" or
// "1059.007"). It is not called Technique because that names the type.
func TechniqueByID(id string) (Technique, bool) {
	key, ok := normalizeTechnique(id)
	if !ok {
		return Technique{}, false
	}
	t, ok := load().techniques[key]
	if !ok {
		return Technique{}, false
	}
	return t.clone(), true
}

// Tactics returns the Enterprise tactics in matrix order.
func Tactics() []Tactic {
	return slices.Clone(load().tactics)
}

// Sources returns the upstream releases the embedded data was built from.
func Sources() []Source {
	return slices.Clone(load().sources)
}

func (t Technique) clone() Technique {
	t.Tactics = slices.Clone(t.Tactics)
	return t
}

// ---- loading ---------------------------------------------------------------

type catalog struct {
	sources     []Source
	cwes        map[string]Weakness
	owaspByCWE  map[string][]OWASPCategory
	capecByCWE  map[string][]AttackPattern
	techByCAPEC map[string][]string
	techniques  map[string]Technique
	tactics     []Tactic
}

func (c *catalog) techniquesFor(ids []string) []Technique {
	var out []Technique
	for _, id := range ids {
		if t, ok := c.techniques[id]; ok {
			out = append(out, t.clone())
		}
	}
	return out
}

var (
	loadOnce sync.Once
	loaded   *catalog
	loadErr  error
)

// load parses the embedded data once. data.json is validated by the package
// tests, so a failure here means a broken build; lookups then find nothing
// rather than panicking.
func load() *catalog {
	loadOnce.Do(func() {
		loaded, loadErr = parse(embedded)
		if loadErr != nil {
			loaded = &catalog{}
		}
	})
	return loaded
}

type dataFile struct {
	Sources []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Date    string `json:"date"`
		URL     string `json:"url"`
	} `json:"sources"`
	OWASP []struct {
		ID   string   `json:"id"`
		Year string   `json:"year"`
		Name string   `json:"name"`
		CWEs []string `json:"cwes"`
	} `json:"owasp"`
	CWEs []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"cwes"`
	CAPECs []struct {
		ID         string   `json:"id"`
		Name       string   `json:"name"`
		CWEs       []string `json:"cwes"`
		Techniques []string `json:"techniques"`
	} `json:"capecs"`
	Tactics []struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		ShortName string `json:"shortname"`
	} `json:"tactics"`
	Techniques []struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Tactics []string `json:"tactics"`
	} `json:"techniques"`
}

func parse(raw []byte) (*catalog, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f dataFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("methodology: decode data: %w", err)
	}

	c := &catalog{
		cwes:        make(map[string]Weakness, len(f.CWEs)),
		owaspByCWE:  map[string][]OWASPCategory{},
		capecByCWE:  map[string][]AttackPattern{},
		techByCAPEC: make(map[string][]string, len(f.CAPECs)),
		techniques:  make(map[string]Technique, len(f.Techniques)),
	}
	for _, s := range f.Sources {
		c.sources = append(c.sources, Source(s))
	}
	tacticIDs := map[string]bool{}
	for _, t := range f.Tactics {
		c.tactics = append(c.tactics, Tactic(t))
		tacticIDs[t.ID] = true
	}
	for _, t := range f.Techniques {
		for _, ta := range t.Tactics {
			if !tacticIDs[ta] {
				return nil, fmt.Errorf("methodology: technique %s: unknown tactic %s", t.ID, ta)
			}
		}
		c.techniques[t.ID] = Technique{ID: t.ID, Name: t.Name, Tactics: t.Tactics}
	}
	for _, w := range f.CWEs {
		c.cwes[w.ID] = Weakness(w)
	}
	for _, o := range f.OWASP {
		cat := OWASPCategory{ID: o.ID, Year: o.Year, Name: o.Name}
		for _, cwe := range o.CWEs {
			c.owaspByCWE[cwe] = append(c.owaspByCWE[cwe], cat)
		}
	}
	// data.json lists CAPECs in numeric order, so appending keeps each
	// per-CWE list sorted.
	for _, p := range f.CAPECs {
		ap := AttackPattern{ID: p.ID, Name: p.Name}
		for _, cwe := range p.CWEs {
			c.capecByCWE[cwe] = append(c.capecByCWE[cwe], ap)
		}
		for _, t := range p.Techniques {
			if _, ok := c.techniques[t]; !ok {
				return nil, fmt.Errorf("methodology: %s maps to unknown technique %s", p.ID, t)
			}
		}
		c.techByCAPEC[p.ID] = p.Techniques
	}
	if len(c.tactics) == 0 || len(c.cwes) == 0 {
		return nil, errors.New("methodology: embedded data is empty")
	}
	return c, nil
}

// ---- id normalization ------------------------------------------------------

func normalizeNumeric(id, prefix string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(id))
	s = strings.TrimPrefix(s, prefix)
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return "", false
	}
	return prefix + strconv.FormatUint(n, 10), true
}

var techniqueIDRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

func normalizeTechnique(id string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(id))
	if !strings.HasPrefix(s, "T") {
		s = "T" + s
	}
	return s, techniqueIDRE.MatchString(s)
}
