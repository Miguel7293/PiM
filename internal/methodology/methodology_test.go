package methodology

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestEmbeddedDataLoads(t *testing.T) {
	load()
	if loadErr != nil {
		t.Fatalf("embedded data.json: %v", loadErr)
	}
}

func TestEmbeddedDataSize(t *testing.T) {
	if n := len(embedded); n >= 3<<20 {
		t.Errorf("data.json is %d bytes, want < 3 MiB", n)
	}
}

func TestSources(t *testing.T) {
	src := Sources()
	var names []string
	for _, s := range src {
		names = append(names, s.Name)
		if s.Version == "" || s.Date == "" || !strings.HasPrefix(s.URL, "https://") {
			t.Errorf("incomplete source %+v", s)
		}
	}
	if want := []string{"CWE", "CAPEC", "ATT&CK Enterprise"}; !slices.Equal(names, want) {
		t.Errorf("sources = %v, want %v", names, want)
	}
}

func TestCWE79IsInjection(t *testing.T) {
	w, ok := CWE("CWE-79")
	if !ok || w.ID != "CWE-79" || !strings.Contains(w.Name, "Web Page Generation") {
		t.Fatalf("CWE-79 = %+v, %v", w, ok)
	}
	cats := OWASPForCWE("CWE-79")
	want := OWASPCategory{ID: "A03", Year: "2021", Name: "Injection"}
	if !slices.Contains(cats, want) {
		t.Errorf("OWASPForCWE(CWE-79) = %+v, want it to contain %+v", cats, want)
	}
}

func TestCWE89HasCAPEC(t *testing.T) {
	ps := CAPECForCWE("CWE-89")
	if len(ps) == 0 {
		t.Fatal("CAPECForCWE(CWE-89) is empty")
	}
	if !slices.ContainsFunc(ps, func(p AttackPattern) bool { return p.ID == "CAPEC-66" }) {
		t.Errorf("CAPECForCWE(CWE-89) = %+v, want CAPEC-66 (SQL Injection)", ps)
	}
}

func TestSomeCWEReachesATTACK(t *testing.T) {
	c := load()
	for cwe := range c.cwes {
		for _, p := range CAPECForCWE(cwe) {
			techs := TechniquesForCAPEC(p.ID)
			if len(techs) == 0 {
				continue
			}
			fromCWE := TechniquesForCWE(cwe)
			for _, tech := range techs {
				if !slices.ContainsFunc(fromCWE, func(x Technique) bool { return x.ID == tech.ID }) {
					t.Errorf("TechniquesForCWE(%s) misses %s reached via %s", cwe, tech.ID, p.ID)
				}
				if _, ok := TechniqueByID(tech.ID); !ok {
					t.Errorf("technique %s from %s is not in the catalog", tech.ID, p.ID)
				}
			}
			return
		}
	}
	t.Fatal("no CWE → CAPEC → ATT&CK chain found")
}

func TestTacticsInMatrixOrder(t *testing.T) {
	// ATT&CK v20.1 (the embedded release) has Stealth and Defense Impairment
	// instead of Defense Evasion: 15 tactics, in matrix column order.
	want := []string{
		"Reconnaissance", "Resource Development", "Initial Access", "Execution",
		"Persistence", "Privilege Escalation", "Stealth", "Defense Impairment",
		"Credential Access", "Discovery", "Lateral Movement", "Collection",
		"Command and Control", "Exfiltration", "Impact",
	}
	var got []string
	for _, ta := range Tactics() {
		got = append(got, ta.Name)
		if !strings.HasPrefix(ta.ID, "TA") || ta.ShortName == "" {
			t.Errorf("incomplete tactic %+v", ta)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("Tactics() =\n%v\nwant\n%v", got, want)
	}
}

func TestEveryTacticHasTechniques(t *testing.T) {
	count := map[string]int{}
	for _, tech := range load().techniques {
		for _, ta := range tech.Tactics {
			count[ta]++
		}
	}
	for _, ta := range Tactics() {
		if count[ta.ID] == 0 {
			t.Errorf("tactic %s (%s) has no techniques", ta.ID, ta.Name)
		}
	}
}

func TestTechniqueByID(t *testing.T) {
	for _, id := range []string{"T1190", "1190", " t1190 "} {
		tech, ok := TechniqueByID(id)
		if !ok || tech.ID != "T1190" || tech.Name != "Exploit Public-Facing Application" {
			t.Errorf("TechniqueByID(%q) = %+v, %v", id, tech, ok)
		}
		if !slices.Contains(tech.Tactics, "TA0001") {
			t.Errorf("T1190 tactics = %v, want Initial Access", tech.Tactics)
		}
	}
	sub, ok := TechniqueByID("T1059.007")
	if !ok || sub.ID != "T1059.007" {
		t.Errorf("sub-technique lookup = %+v, %v", sub, ok)
	}
}

func TestPrefixedAndBareIDsMatch(t *testing.T) {
	for _, pair := range [][2]string{{"CWE-89", "89"}, {"cwe-89", " 89 "}} {
		a, okA := CWE(pair[0])
		b, okB := CWE(pair[1])
		if !okA || !okB || a != b {
			t.Errorf("CWE(%q)=%v,%v vs CWE(%q)=%v,%v", pair[0], a, okA, pair[1], b, okB)
		}
		if !slices.Equal(OWASPForCWE(pair[0]), OWASPForCWE(pair[1])) ||
			!slices.Equal(CAPECForCWE(pair[0]), CAPECForCWE(pair[1])) ||
			len(TechniquesForCWE(pair[0])) != len(TechniquesForCWE(pair[1])) {
			t.Errorf("lookups differ between %q and %q", pair[0], pair[1])
		}
	}
	a, b := TechniquesForCAPEC("CAPEC-13"), TechniquesForCAPEC("13")
	if len(a) != len(b) || len(a) == 0 {
		t.Errorf("TechniquesForCAPEC: CAPEC-13=%v, 13=%v", a, b)
	}
}

func TestUnknownIDs(t *testing.T) {
	for _, id := range []string{"", "CWE-", "CWE-999999", "abc", "CWE-79x", "-1"} {
		if _, ok := CWE(id); ok {
			t.Errorf("CWE(%q) found", id)
		}
		if OWASPForCWE(id) != nil || CAPECForCWE(id) != nil || TechniquesForCWE(id) != nil {
			t.Errorf("lookups for %q not empty", id)
		}
	}
	for _, id := range []string{"", "CAPEC-999999", "CAPEC-x"} {
		if TechniquesForCAPEC(id) != nil {
			t.Errorf("TechniquesForCAPEC(%q) not empty", id)
		}
	}
	for _, id := range []string{"", "T9999", "T12", "TA0001"} {
		if _, ok := TechniqueByID(id); ok {
			t.Errorf("TechniqueByID(%q) found", id)
		}
	}
}

func TestResultsAreSortedCopies(t *testing.T) {
	ps := CAPECForCWE("CWE-89")
	num := func(id string) int {
		n, _ := strconv.Atoi(strings.TrimPrefix(id, "CAPEC-"))
		return n
	}
	if !slices.IsSortedFunc(ps, func(a, b AttackPattern) int { return cmp.Compare(num(a.ID), num(b.ID)) }) {
		t.Errorf("CAPECForCWE not in numeric order: %v", ps)
	}
	techs := TechniquesForCWE("CWE-89")
	if !slices.IsSortedFunc(techs, func(a, b Technique) int { return strings.Compare(a.ID, b.ID) }) {
		t.Errorf("TechniquesForCWE not sorted: %v", techs)
	}

	ps[0].Name = "mutated"
	if CAPECForCWE("CWE-89")[0].Name == "mutated" {
		t.Error("CAPECForCWE returned shared storage")
	}
	tech, _ := TechniqueByID("T1190")
	tech.Tactics[0] = "mutated"
	if again, _ := TechniqueByID("T1190"); again.Tactics[0] == "mutated" {
		t.Error("TechniqueByID shares the tactics slice")
	}
	ta := Tactics()
	ta[0].Name = "mutated"
	if Tactics()[0].Name == "mutated" {
		t.Error("Tactics returned shared storage")
	}
}

func TestConcurrentUse(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				CWE("79")
				OWASPForCWE("CWE-79")
				TechniquesForCWE("CWE-89")
				Tactics()
				TechniqueByID("T1190")
			}
		}()
	}
	wg.Wait()
}

func TestParseRejectsInconsistentData(t *testing.T) {
	cases := map[string]string{
		"unknown field": `{"bogus": 1}`,
		"unknown tactic": `{"cwes":[{"id":"CWE-1","name":"x"}],"tactics":[{"id":"TA0001","name":"a","shortname":"a"}],
			"techniques":[{"id":"T1000","name":"t","tactics":["TA0099"]}]}`,
		"unknown technique": `{"cwes":[{"id":"CWE-1","name":"x"}],"tactics":[{"id":"TA0001","name":"a","shortname":"a"}],
			"capecs":[{"id":"CAPEC-1","name":"c","techniques":["T1000"]}]}`,
		"empty": `{}`,
	}
	for name, doc := range cases {
		if _, err := parse([]byte(doc)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
