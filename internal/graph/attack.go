package graph

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
)

// Attack graph vocabulary. Nodes are states an attacker could reach; edges are
// actions between states, labelled with the ATT&CK technique and the finding
// that enables them (Attrs "technique" and "finding"). It is built on top of
// the structure graph and never confirmed by exploitation.
const (
	AttackState NodeKind = "attack_state"
	AttackStep  EdgeKind = "attack_step"
)

// AttackGraph's zero value is ready for use, like Graph.
type AttackGraph struct{ Graph }

// AttackStart is the state every attack path begins from. A state node whose
// Attrs["goal"] is "true" ends a path.
const AttackStart = "state:none"

// AttackPath is a chain of attack steps from AttackStart to a goal state.
// Priority is the highest step priority along the path.
type AttackPath struct {
	States   []string `json:"states"`
	Steps    []Edge   `json:"steps"`
	Priority float64  `json:"priority"`
}

// MarshalPaths returns two-space-indented JSON with a trailing newline,
// matching Graph.MarshalJSON. A nil slice is written as [].
func MarshalPaths(paths []AttackPath) ([]byte, error) {
	if paths == nil {
		paths = []AttackPath{}
	}
	data, err := json.MarshalIndent(paths, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal attack paths: %w", err)
	}
	return append(data, '\n'), nil
}

// Paths returns up to maxPaths simple paths of at most maxLen steps from
// AttackStart to a goal state, ordered by priority (highest first), then by
// length (shortest first), then by the order of their steps in Edges. The
// result is the exact top maxPaths under that order. priority scores each
// step; nil or NaN scores count as zero.
//
// Parallel steps make the number of paths grow multiplicatively, so paths are
// generated one priority level and one length at a time, pruned with a
// reachability table: on an acyclic graph every explored branch yields a path
// and the work is proportional to maxPaths*maxLen, however dense the graph.
func (g *AttackGraph) Paths(maxPaths, maxLen int, priority func(Edge) float64) []AttackPath {
	if g == nil || maxPaths <= 0 || maxLen <= 0 {
		return nil
	}
	if _, ok := g.Node(AttackStart); !ok {
		return nil
	}
	goal := map[string]bool{}
	for _, n := range g.Nodes() {
		if n.Kind == AttackState && n.Attrs["goal"] == "true" {
			goal[n.ID] = true
		}
	}
	type step struct {
		edge Edge
		prio float64
	}
	out := map[string][]step{}
	var levels []float64
	seen := map[float64]bool{}
	for _, e := range g.Edges() {
		if e.Kind != AttackStep {
			continue
		}
		p := 0.0
		if priority != nil {
			p = priority(e)
		}
		if math.IsNaN(p) {
			p = 0
		}
		out[e.From] = append(out[e.From], step{e, p})
		if !seen[p] {
			seen[p] = true
			levels = append(levels, p)
		}
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(levels)))

	var result []AttackPath
	for _, level := range levels {
		// reach[r][v]: a goal is r steps from v using steps scored <= level.
		// tight[r][v]: the same, using at least one step scored == level.
		reach := []map[string]bool{goal}
		tight := []map[string]bool{{}}
		for r := 1; r <= maxLen; r++ {
			reach = append(reach, map[string]bool{})
			tight = append(tight, map[string]bool{})
			for from, steps := range out {
				if goal[from] {
					continue
				}
				for _, s := range steps {
					if s.prio > level {
						continue
					}
					if reach[r-1][s.edge.To] {
						reach[r][from] = true
						if s.prio == level {
							tight[r][from] = true
						}
					}
					if tight[r-1][s.edge.To] {
						tight[r][from] = true
					}
				}
			}
		}
		for length := 1; length <= maxLen; length++ {
			if !tight[length][AttackStart] {
				continue
			}
			visited := map[string]bool{AttackStart: true}
			states := []string{AttackStart}
			var chosen []Edge
			var walk func(at string, left int, isTight bool) bool
			walk = func(at string, left int, isTight bool) bool {
				if left == 0 {
					if goal[at] && isTight {
						result = append(result, AttackPath{
							States:   append([]string(nil), states...),
							Steps:    append([]Edge(nil), chosen...),
							Priority: level,
						})
					}
					return len(result) >= maxPaths
				}
				for _, s := range out[at] {
					to := s.edge.To
					if s.prio > level || visited[to] {
						continue
					}
					nextTight := isTight || s.prio == level
					if nextTight && !reach[left-1][to] || !nextTight && !tight[left-1][to] {
						continue
					}
					visited[to] = true
					states = append(states, to)
					chosen = append(chosen, s.edge)
					done := walk(to, left-1, nextTight)
					visited[to] = false
					states = states[:len(states)-1]
					chosen = chosen[:len(chosen)-1]
					if done {
						return true
					}
				}
				return false
			}
			if walk(AttackStart, length, false) {
				return result
			}
		}
	}
	return result
}
