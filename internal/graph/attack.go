package graph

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
