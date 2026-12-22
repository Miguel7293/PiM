package jsimports

import (
	"context"
	"slices"
	"strings"

	"github.com/odvcencio/gotreesitter"
)

type walker struct {
	ctx   context.Context
	lang  *gotreesitter.Language
	src   []byte
	root  *scope
	path  []*gotreesitter.Node // ancestors of the node being visited
	steps int
	// work counts the bindings looked at since ctx was last checked.
	work int
	err  error

	modules []*module
	refs    []reference
	hazards []hazard
	// bound holds, by position, the identifiers that will be declared with an
	// import as their value.
	bound map[uint32]binding
	// loaders are the names that may be a require function.
	loaders map[string]bool
	// followed counts, by line, the createRequire calls stored in a loader.
	followed map[int]int
}

// reference is a use of an identifier, resolved when all scopes are known.
type reference struct {
	name  string
	scope *scope
	line  int
	use   use
	// loader is set if the name was known to be a loader when it was visited.
	loader bool
}

// hazard is a reason for the result to be incomplete, unless the global it
// depends on is shadowed.
type hazard struct {
	reason Reason
	name   string // "" if it does not depend on a name
	scope  *scope
}

func newWalker(ctx context.Context, lang *gotreesitter.Language, src []byte) *walker {
	return &walker{
		ctx:     ctx,
		lang:    lang,
		src:     src,
		root:    newScope(nil, true),
		bound:   make(map[uint32]binding),
		loaders: map[string]bool{"require": true},

		followed: make(map[int]int),
	}
}

func (w *walker) kind(n *gotreesitter.Node) string { return n.Type(w.lang) }

func (w *walker) field(n *gotreesitter.Node, name string) *gotreesitter.Node {
	return n.ChildByFieldName(name, w.lang)
}

// firstNamed returns the first child that is neither a token nor a comment.
func (w *walker) firstNamed(n *gotreesitter.Node) *gotreesitter.Node {
	for _, c := range n.Children() {
		if c.IsNamed() && w.kind(c) != "comment" {
			return c
		}
	}
	return nil
}

func (w *walker) childOfKind(n *gotreesitter.Node, kind string) *gotreesitter.Node {
	for _, c := range n.Children() {
		if w.kind(c) == kind {
			return c
		}
	}
	return nil
}

// named returns the children of n that are not tokens. Node.Child and
// Node.NamedChild take time proportional to the index, so a loop over them is
// quadratic; Node.Children is not.
func named(n *gotreesitter.Node) []*gotreesitter.Node {
	children := n.Children()
	out := make([]*gotreesitter.Node, 0, len(children))
	for _, c := range children {
		if c.IsNamed() {
			out = append(out, c)
		}
	}
	return out
}

func same(a, b *gotreesitter.Node) bool {
	return a != nil && b != nil && a.StartByte() == b.StartByte() && a.EndByte() == b.EndByte()
}

// enter records n as an ancestor. It returns false if the walk must stop.
func (w *walker) enter(n *gotreesitter.Node) bool {
	if w.err != nil {
		return false
	}
	if len(w.path) >= maxDepth {
		w.err = ErrTooDeep
		return false
	}
	if w.steps++; w.steps%1024 == 0 {
		if w.err = w.ctx.Err(); w.err != nil {
			return false
		}
	}
	w.path = append(w.path, n)
	return true
}

func (w *walker) leave() { w.path = w.path[:len(w.path)-1] }

// visitChildren visits every child of n except the skipped ones.
func (w *walker) visitChildren(n *gotreesitter.Node, s *scope, skip ...*gotreesitter.Node) {
	for _, c := range named(n) {
		if !slices.ContainsFunc(skip, func(x *gotreesitter.Node) bool { return same(x, c) }) {
			w.visit(c, s)
		}
	}
}

func (w *walker) visit(n *gotreesitter.Node, s *scope) {
	if n == nil || !w.enter(n) {
		return
	}
	defer w.leave()

	switch w.kind(n) {
	case "import_statement":
		w.importStatement(n, s, false)
	case "export_statement":
		w.exportStatement(n, s)
	case "import_alias": // import a = b.c
		name := w.firstNamed(n)
		w.declare(name, s, localBinding)
		w.visitChildren(n, s, name)

	case "identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern":
		w.identifier(n, s)
	case "call_expression", "new_expression":
		w.call(n, s)
	case "assignment_expression":
		// Overwriting a variable is not a use of its value.
		if left := w.field(n, "left"); left != nil && w.kind(left) == "identifier" {
			if name := w.name(left); w.loaders[name] {
				w.hazard(RequireEscapes, left, name, s)
			}
			w.visitChildren(n, s, left)
		} else {
			w.visitChildren(n, s)
		}

	case "variable_declaration":
		w.variables(n, s, s.fn)
	case "lexical_declaration", "using_declaration":
		w.variables(n, s, s)
	case "function_declaration", "generator_function_declaration":
		name := w.field(n, "name")
		w.declare(name, s, localBinding)
		w.function(n, newScope(s, true), name)
	case "function_expression", "generator_function", "arrow_function":
		inner := newScope(s, true)
		name := w.field(n, "name")
		w.declare(name, inner, localBinding)
		w.function(n, inner, name)
	case "method_definition":
		name := w.field(n, "name")
		w.visit(name, s) // may be computed
		w.function(n, newScope(s, true), name)
	case "class_declaration", "abstract_class_declaration":
		name := w.field(n, "name")
		w.declare(name, s, localBinding)
		w.visitChildren(n, s, name)
	case "class":
		inner := newScope(s, false)
		name := w.field(n, "name")
		w.declare(name, inner, localBinding)
		w.visitChildren(n, inner, name)
	case "enum_declaration":
		name := w.field(n, "name")
		w.declare(name, s, localBinding)
		w.visitChildren(n, s, name)
	case "internal_module", "module": // namespace a {}
		name := w.field(n, "name")
		if name != nil && w.kind(name) == "identifier" {
			w.declare(name, s, localBinding)
		}
		w.visitChildren(n, newScope(s, true), name)

	case "statement_block", "for_statement", "switch_body":
		w.visitChildren(n, newScope(s, false))
	case "class_static_block":
		w.visitChildren(n, newScope(s, true))
	case "catch_clause":
		inner := newScope(s, false)
		param := w.field(n, "parameter")
		w.pattern(param, inner, inner, localBinding)
		w.visitChildren(n, inner, param)
	case "for_in_statement":
		w.forIn(n, s)

	case "jsx_opening_element", "jsx_self_closing_element":
		// A lowercase tag is an HTML element, not a variable.
		name := w.field(n, "name")
		if name != nil && w.kind(name) == "identifier" {
			if c := w.text(name)[0]; c >= 'a' && c <= 'z' {
				w.visitChildren(n, s, name)
				return
			}
		}
		w.visitChildren(n, s)
	case "jsx_closing_element", "jsx_namespace_name":

	case "meta_property":
		w.importMeta(n, s)
	case "member_expression", "subscript_expression":
		w.property(n, s)
		w.visitChildren(n, s)

	case "as_expression", "satisfies_expression":
		value := w.firstNamed(n)
		w.visit(value, s)
		w.typeChildren(n, value)
	case "function_signature": // overload; the implementation follows
		w.typeChildren(n, nil)
	case "ambient_declaration", "interface_declaration", "type_alias_declaration",
		"type_annotation", "type_arguments", "type_parameters", "implements_clause",
		"asserts_annotation", "type_predicate_annotation", "omitting_type_annotation",
		"opting_type_annotation", "adding_type_annotation", "index_signature",
		"method_signature", "abstract_method_signature":
		w.typeChildren(n, nil)

	default:
		w.visitChildren(n, s)
	}
}

// types looks for imports in code that does not exist at run time.
func (w *walker) types(n *gotreesitter.Node) {
	if !w.enter(n) {
		return
	}
	defer w.leave()
	switch w.kind(n) {
	case "import_type": // import("x").T
		if spec, ok := w.constant(w.childOfKind(n, "string")); ok {
			w.add(n, spec).imp.TypeOnly = true
		}
		w.typeChildren(n, nil)
	case "import_statement":
		w.importStatement(n, newScope(nil, true), true)
	default:
		w.typeChildren(n, nil)
	}
}

func (w *walker) typeChildren(n, skip *gotreesitter.Node) {
	for _, c := range named(n) {
		if !same(c, skip) {
			w.types(c)
		}
	}
}

// add records an import that starts at n.
func (w *walker) add(n *gotreesitter.Node, spec string) *module {
	m := &module{
		imp: Import{Specifier: spec, Package: packageName(spec), Line: line(n)},
		pos: n.StartByte(),
	}
	w.modules = append(w.modules, m)
	return m
}

func (w *walker) importStatement(n *gotreesitter.Node, s *scope, typeOnly bool) {
	source := n
	required := w.childOfKind(n, "import_require_clause") // import x = require("x")
	if required != nil {
		source = required
	}
	spec, ok := w.constant(w.childOfKind(source, "string"))
	if !ok {
		w.err = ErrSyntax
		return
	}
	m := w.add(n, spec)
	m.imp.TypeOnly = typeOnly || w.childOfKind(n, "type") != nil

	bind := func(name *gotreesitter.Node, member string, onlyType bool) {
		// A type may share its name with a value, so it declares nothing.
		if name == nil || onlyType || m.imp.TypeOnly {
			return
		}
		if member == "default" {
			member = ""
		}
		s.declare(w.name(name), binding{kind: moduleBinding, mod: m, member: member})
	}
	if required != nil {
		bind(w.firstNamed(required), "", false)
		return
	}
	clause := w.childOfKind(n, "import_clause")
	if clause == nil {
		return
	}
	for _, c := range named(clause) {
		switch w.kind(c) {
		case "identifier":
			bind(c, "", false)
		case "namespace_import":
			bind(w.childOfKind(c, "identifier"), "", false)
		case "named_imports":
			for _, item := range named(c) {
				if w.kind(item) != "import_specifier" {
					continue
				}
				name, alias := w.field(item, "name"), w.field(item, "alias")
				if alias == nil {
					alias = name
				}
				bind(alias, w.exportName(name), w.childOfKind(item, "type") != nil)
			}
		}
	}
}

// exportName returns a name in an import or export list, which may be a string.
func (w *walker) exportName(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	if s, ok := w.constant(n); ok {
		return s
	}
	return w.name(n)
}

func (w *walker) exportStatement(n *gotreesitter.Node, s *scope) {
	clause := w.childOfKind(n, "export_clause")
	source := w.field(n, "source")
	typeOnly := w.childOfKind(n, "type") != nil
	if source == nil && clause == nil {
		w.visitChildren(n, s)
		return
	}
	var m *module
	if source != nil {
		spec, ok := w.constant(source)
		if !ok {
			w.err = ErrSyntax
			return
		}
		m = w.add(n, spec)
		m.imp.TypeOnly = typeOnly
		m.imp.WholeUse = clause == nil && !typeOnly // export * from
	}
	if clause == nil || typeOnly {
		return
	}
	for _, item := range named(clause) {
		if w.kind(item) != "export_specifier" || w.childOfKind(item, "type") != nil {
			continue
		}
		name := w.field(item, "name")
		if name == nil {
			w.err = ErrSyntax
			return
		}
		if m != nil {
			m.imp.Members = append(m.imp.Members, Member{w.exportName(name), line(name)})
			continue
		}
		local := w.name(name)
		if w.loaders[local] || local == "module" {
			w.hazard(RequireEscapes, name, local, s)
		}
		w.refs = append(w.refs, reference{local, s, line(name), use{whole: true}, w.loaders[local]})
	}
}

// declare adds the identifier n to a scope. If an import was bound to it, that
// is its value; otherwise the binding is of the given kind.
func (w *walker) declare(n *gotreesitter.Node, s *scope, kind bindingKind) {
	if n == nil {
		return
	}
	b, ok := w.bound[n.StartByte()]
	if !ok {
		b = binding{kind: kind}
	}
	s.declare(w.name(n), b)
}

// pattern declares the names in a binding pattern in target and visits its
// default values and computed keys in s.
func (w *walker) pattern(n *gotreesitter.Node, s, target *scope, kind bindingKind) {
	if n == nil || !w.enter(n) {
		return
	}
	defer w.leave()
	switch w.kind(n) {
	case "identifier", "shorthand_property_identifier_pattern":
		if w.kind(n) != "identifier" && w.name(n) == "mainModule" {
			w.hazard(RequireEscapes, n, "", s)
		}
		w.declare(n, target, kind)
	case "assignment_pattern", "object_assignment_pattern":
		w.pattern(w.field(n, "left"), s, target, kind)
		w.visit(w.field(n, "right"), s)
	case "pair_pattern":
		key := w.field(n, "key")
		if name, _ := w.propertyKey(key); name == "mainModule" {
			w.hazard(RequireEscapes, n, "", s)
		}
		w.visit(key, s)
		w.pattern(w.field(n, "value"), s, target, kind)
	case "required_parameter", "optional_parameter":
		p := w.field(n, "pattern")
		w.pattern(p, s, target, kind)
		w.visitChildren(n, s, p)
	case "object_pattern", "array_pattern", "rest_pattern", "formal_parameters":
		for _, c := range named(n) {
			w.pattern(c, s, target, kind)
		}
	default:
		w.visit(n, s)
	}
}

func (w *walker) function(n *gotreesitter.Node, inner *scope, name *gotreesitter.Node) {
	params := w.field(n, "parameters")
	if params == nil {
		params = w.field(n, "parameter")
	}
	w.pattern(params, inner, inner, localBinding)
	w.visitChildren(n, inner, name, params)
}

func (w *walker) variables(n *gotreesitter.Node, s, target *scope) {
	for _, d := range named(n) {
		if w.kind(d) != "variable_declarator" {
			continue
		}
		if !w.enter(d) {
			return
		}
		name, value := w.field(d, "name"), w.field(d, "value")
		kind := opaqueBinding
		if value != nil {
			switch w.kind(value) {
			case "arrow_function", "function_expression", "generator_function", "class":
				kind = localBinding
			}
			if w.makesLoader(d) {
				kind = loaderBinding
				w.loaders[w.name(name)] = true
			}
		}
		// The value goes first: it may bind an import to the names.
		w.visitChildren(d, s, name)
		w.pattern(name, s, target, kind)
		w.leave()
	}
}

func (w *walker) forIn(n *gotreesitter.Node, s *scope) {
	inner := newScope(s, false)
	left := w.field(n, "left")
	kind := w.field(n, "kind")
	if kind == nil {
		w.visitChildren(n, inner)
		return
	}
	target := inner
	if w.text(kind) == "var" {
		target = s.fn
	}
	w.pattern(left, inner, target, opaqueBinding)
	w.visitChildren(n, inner, left)
}

func (w *walker) identifier(n *gotreesitter.Node, s *scope) {
	name := w.name(n)
	w.mention(n, name, s)
	w.refs = append(w.refs, reference{
		name, s, line(n), w.classify(n, w.path[:len(w.path)-1], false, false), w.loaders[name],
	})
}

func (w *walker) hazard(kind ReasonKind, n *gotreesitter.Node, name string, s *scope) {
	w.hazards = append(w.hazards, hazard{Reason{kind, line(n)}, name, s})
}

func (w *walker) call(n *gotreesitter.Node, s *scope) {
	defer w.visitChildren(n, s)

	callee := w.field(n, "function")
	if callee == nil {
		callee = w.field(n, "constructor")
	}
	callee = w.unwrap(callee)
	if callee == nil {
		return
	}
	// first stays nil for new f and f`x`, which are not constant either.
	var first *gotreesitter.Node
	args := w.field(n, "arguments")
	if args != nil && w.kind(args) == "arguments" {
		first = w.firstNamed(args)
	}

	switch w.kind(callee) {
	case "import":
		spec, ok := w.constant(first)
		if !ok {
			w.hazard(DynamicImport, n, "", s)
			return
		}
		w.load(w.add(n, spec), n, true)
	case "identifier":
		name := w.name(callee)
		switch {
		case w.loaders[name]:
			w.require(n, first, name, s)
		case name == "Function":
			w.hazard(CodeEval, n, name, s)
		case name == "importScripts",
			w.kind(n) == "new_expression" && (name == "Worker" || name == "SharedWorker"):
			w.hazard(FileLoad, n, name, s)
		case name == "define" && args != nil && w.childOfKind(args, "array") != nil:
			w.hazard(AMDDefine, n, name, s)
		}
	case "member_expression", "subscript_expression":
		object, property := w.access(callee)
		object = w.unwrap(object)
		if object == nil {
			return
		}
		switch w.kind(object) {
		case "identifier":
			name := w.name(object)
			switch {
			case name == "module" && property == "require":
				w.require(n, first, name, s)
			case w.loaders[name] && property == "resolve":
				w.resolve(n, first, name, s, DynamicRequire)
			case globalObjects[name] && w.kind(n) == "new_expression" && (property == "Worker" || property == "SharedWorker"):
				w.hazard(FileLoad, n, name, s)
			}
		case "meta_property":
			if property == "resolve" {
				w.resolve(n, first, "", s, DynamicImport)
			}
		}
	}
}

// resolve records a call that finds a module without loading it. What is done
// with the path is not followed, so any part of the module may be used.
func (w *walker) resolve(n, arg *gotreesitter.Node, callee string, s *scope, dynamic ReasonKind) {
	spec, ok := w.constant(arg)
	if !ok {
		w.hazard(dynamic, n, callee, s)
		return
	}
	m := w.add(n, spec)
	m.callee, m.scope, m.imp.WholeUse = callee, s, true
}

func (w *walker) require(n, arg *gotreesitter.Node, callee string, s *scope) {
	spec, ok := w.constant(arg)
	if !ok {
		w.hazard(DynamicRequire, n, callee, s)
		return
	}
	m := w.add(n, spec)
	m.callee, m.scope = callee, s
	w.load(m, n, false)
}

// load records what is done with the value of a require or import() call.
func (w *walker) load(m *module, n *gotreesitter.Node, promise bool) {
	u := w.classify(n, w.path[:len(w.path)-1], promise, true)
	m.imp.Members = append(m.imp.Members, u.members...)
	m.imp.WholeUse = u.whole
	for _, b := range u.binds {
		w.bound[b.pos] = binding{kind: moduleBinding, mod: m, member: b.member}
	}
}

// stopped counts n units of work and reports whether ctx is done.
func (w *walker) stopped(n int) bool {
	if w.work += n; w.work >= 1<<16 {
		w.work = 0
		w.err = w.ctx.Err()
	}
	return w.err != nil
}

func (w *walker) finish() Result {
	members := 0
	for _, r := range w.refs {
		bindings := r.scope.lookup(r.name)
		if w.stopped(64 + len(bindings)) {
			return Result{}
		}
		for _, b := range bindings {
			if b.kind == loaderBinding && !r.loader {
				// Used above its declaration, where it was not recognised.
				w.hazards = append(w.hazards, hazard{reason: Reason{RequireEscapes, r.line}})
			}
			if b.kind != moduleBinding {
				continue
			}
			imp := &b.mod.imp
			if members += max(1, len(r.use.members)); members > maxMembers {
				w.err = ErrTooComplex
				return Result{}
			}
			if b.member != "" {
				imp.Members = append(imp.Members, Member{b.member, r.line})
				continue
			}
			imp.Members = append(imp.Members, r.use.members...)
			imp.WholeUse = imp.WholeUse || r.use.whole
		}
	}

	var res Result
	slices.SortStableFunc(w.modules, func(a, b *module) int { return int(a.pos) - int(b.pos) })
	for _, m := range w.modules {
		if m.callee != "" {
			if w.stopped(64 + len(m.scope.lookup(m.callee))) {
				return Result{}
			}
			switch m.scope.loader(m.callee) {
			case notLoader:
				continue
			case maybeLoader:
				res.Incomplete = append(res.Incomplete, Reason{RequireEscapes, m.imp.Line})
				continue
			}
		}
		res.Incomplete = append(res.Incomplete, w.moduleHazards(m.imp)...)
		slices.SortStableFunc(m.imp.Members, func(a, b Member) int {
			if a.Line != b.Line {
				return a.Line - b.Line
			}
			return strings.Compare(a.Name, b.Name)
		})
		m.imp.Members = slices.Compact(m.imp.Members)
		res.Imports = append(res.Imports, m.imp)
	}
	for _, h := range w.hazards {
		if h.name != "" && w.stopped(64+len(h.scope.lookup(h.name))) {
			return Result{}
		}
		var active bool
		switch {
		case h.name == "":
			active = true
		case w.loaders[h.name]:
			active = h.scope.loader(h.name) != notLoader
		default:
			active = h.scope.lookup(h.name) == nil
		}
		if active {
			res.Incomplete = append(res.Incomplete, h.reason)
		}
	}
	slices.SortStableFunc(res.Incomplete, func(a, b Reason) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(string(a.Kind), string(b.Kind))
	})
	res.Incomplete = slices.Compact(res.Incomplete)
	return res
}
