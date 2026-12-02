package findings

import (
	"fmt"
	"sort"
)

// Gap records a component an agent could not assess (for example, a version
// range that cannot be matched, or an ecosystem missing from the mirror).
// Reports list gaps so that "no findings" is never mistaken for "safe".
type Gap struct {
	ComponentID string `json:"component_id"`
	Agent       string `json:"agent"`
	Reason      string `json:"reason"`
}

// AddGap records g once; identical gaps are deduplicated.
func (s *Set) AddGap(g Gap) error {
	if g.ComponentID == "" || g.Agent == "" || g.Reason == "" {
		return fmt.Errorf("add gap: component ID, agent and reason are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gaps == nil {
		s.gaps = make(map[Gap]bool)
	}
	s.gaps[g] = true
	return nil
}

// Gaps returns recorded gaps sorted by component, agent and reason.
func (s *Set) Gaps() []Gap {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]Gap, 0, len(s.gaps))
	for g := range s.gaps {
		result = append(result, g)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.ComponentID != b.ComponentID {
			return a.ComponentID < b.ComponentID
		}
		if a.Agent != b.Agent {
			return a.Agent < b.Agent
		}
		return a.Reason < b.Reason
	})
	return result
}
