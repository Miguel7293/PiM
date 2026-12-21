package jsimports

import "github.com/odvcencio/gotreesitter"

// use is what an expression that evaluates to a module object is used for.
type use struct {
	members []Member
	whole   bool
	binds   []bind
}

// bind is an identifier, by position, that receives the module object or one of
// its members.
type bind struct {
	pos    uint32
	member string
}

// classify follows the value of n through its ancestors, the closest last.
// With promise set the value is a promise of the module. With follow set,
// variables that receive the value are returned in binds; without it they count
// as a use of the whole module.
func (w *walker) classify(n *gotreesitter.Node, ancestors []*gotreesitter.Node, promise, follow bool) use {
	var u use
	for i := len(ancestors) - 1; i >= 0; i-- {
		p := ancestors[i]
		switch w.kind(p) {
		case "parenthesized_expression", "non_null_expression", "as_expression",
			"satisfies_expression", "type_assertion":
			n = p
			continue
		case "await_expression":
			promise = false
			n = p
			continue
		case "expression_statement", "unary_expression": // typeof, void, !
			return u
		}
		if promise {
			w.then(&u, p, ancestors[:i])
			return u
		}

		switch w.kind(p) {
		case "member_expression", "nested_identifier":
			property := w.field(p, "property")
			if property == nil || !same(w.field(p, "object"), n) {
				u.whole = true
				return u
			}
			name := w.name(property)
			u.members = append(u.members, Member{name, line(property)})
			if name != "default" {
				return u
			}
		case "subscript_expression":
			index := w.field(p, "index")
			name, ok := w.constant(index)
			if !ok || !same(w.field(p, "object"), n) {
				u.whole = true
				return u
			}
			u.members = append(u.members, Member{name, line(index)})
			if name != "default" {
				return u
			}
		case "call_expression", "new_expression", "decorator", "class_heritage", "extends_clause",
			"jsx_opening_element", "jsx_self_closing_element":
			// The result may lead to any member, as in _(list).map(f).
			u.members = append(u.members, Member{"default", line(n)})
			u.whole = true
			return u
		case "variable_declarator":
			exported := i >= 2 && w.kind(ancestors[i-2]) == "export_statement"
			w.assign(&u, w.field(p, "name"), follow && !exported)
			return u
		case "assignment_expression":
			w.assign(&u, w.field(p, "left"), false)
			if i == 0 || !w.discarded(ancestors[:i]) {
				u.whole = true
			}
			return u
		default:
			u.whole = true
			return u
		}
		// interop: x.default stands for the module as much as x does.
		n = p
	}
	u.whole = true
	return u
}

// discarded reports whether the value of the expression under these ancestors
// is thrown away.
func (w *walker) discarded(ancestors []*gotreesitter.Node) bool {
	for i := len(ancestors) - 1; i >= 0; i-- {
		switch w.kind(ancestors[i]) {
		case "parenthesized_expression":
			continue
		case "expression_statement":
			return true
		}
		return false
	}
	return false
}

// assign records a module object being stored in target.
func (w *walker) assign(u *use, target *gotreesitter.Node, follow bool) {
	if target == nil {
		u.whole = true
		return
	}
	switch w.kind(target) {
	case "identifier":
		if follow {
			u.binds = append(u.binds, bind{pos: target.StartByte()})
			return
		}
		u.whole = true
	case "object_pattern":
		for _, item := range named(target) {
			w.assignProperty(u, item, follow)
		}
	default:
		u.whole = true
	}
}

func (w *walker) assignProperty(u *use, item *gotreesitter.Node, follow bool) {
	var name string
	key, local := item, item
	switch w.kind(item) {
	case "comment":
		return
	case "shorthand_property_identifier_pattern":
		name = w.name(item)
	case "object_assignment_pattern": // { a = 1 }
		key = w.field(item, "left")
		if key == nil || w.kind(key) != "shorthand_property_identifier_pattern" {
			u.whole = true
			return
		}
		local, name = key, w.name(key)
	case "pair_pattern":
		key, local = w.field(item, "key"), w.field(item, "value")
		if local != nil && w.kind(local) == "assignment_pattern" { // { a: b = 1 }
			local = w.field(local, "left")
		}
		var ok bool
		if name, ok = w.propertyKey(key); !ok {
			u.whole = true
			return
		}
	default: // ...rest
		u.whole = true
		return
	}

	simple := local != nil && (w.kind(local) == "identifier" || w.kind(local) == "shorthand_property_identifier_pattern")
	if name == "default" {
		u.members = append(u.members, Member{name, line(key)})
		if follow && simple {
			u.binds = append(u.binds, bind{pos: local.StartByte()})
		} else {
			u.whole = true
		}
		return
	}
	if follow && simple {
		u.binds = append(u.binds, bind{local.StartByte(), name})
		return
	}
	u.members = append(u.members, Member{name, line(key)})
}

func (w *walker) propertyKey(key *gotreesitter.Node) (string, bool) {
	if key == nil {
		return "", false
	}
	switch w.kind(key) {
	case "property_identifier":
		return w.name(key), true
	case "computed_property_name":
		return w.constant(w.firstNamed(key))
	}
	return w.constant(key)
}

// then handles import("x").then(m => ...). Anything else done to the promise
// counts as a use of the whole module.
func (w *walker) then(u *use, p *gotreesitter.Node, ancestors []*gotreesitter.Node) {
	u.whole = true
	if w.kind(p) != "member_expression" || len(ancestors) == 0 {
		return
	}
	property, call := w.field(p, "property"), ancestors[len(ancestors)-1]
	if property == nil || w.name(property) != "then" || w.kind(call) != "call_expression" ||
		!same(w.field(call, "function"), p) {
		return
	}
	args := w.field(call, "arguments")
	if args == nil {
		return
	}
	callback := w.firstNamed(args)
	if callback == nil {
		return
	}
	switch w.kind(callback) {
	case "arrow_function", "function_expression":
	default:
		return
	}
	param := w.field(callback, "parameter")
	if param == nil {
		params := w.field(callback, "parameters")
		if params == nil {
			return
		}
		param = w.firstNamed(params)
	}
	u.whole = false
	if param == nil { // the module is loaded and ignored
		return
	}
	if pattern := w.field(param, "pattern"); pattern != nil { // TypeScript
		param = pattern
	}
	w.assign(u, param, true)
}
