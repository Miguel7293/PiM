package jsimports

import (
	"slices"
	"strings"

	"github.com/odvcencio/gotreesitter"
)

// This file decides which mentions of the functions that load modules are
// understood. The rule is to accept a short list of known forms and to report
// everything else, so that a missing import is never a silent one.

// globalObjects are the names whose properties are the global variables.
var globalObjects = map[string]bool{"globalThis": true, "global": true, "window": true, "self": true}

// moduleInfo are the properties of a CommonJS module that do not lead to a
// function that loads others. "hot" is the bundlers' hot reload API.
var moduleInfo = map[string]bool{
	"exports": true, "id": true, "filename": true, "loaded": true, "path": true, "paths": true, "hot": true,
}

// nodeModuleInfo are the exports of node:module that load nothing.
var nodeModuleInfo = map[string]bool{
	"default": true, "builtinModules": true, "isBuiltin": true, "findPackageJSON": true, "findSourceMap": true,
	"SourceMap": true, "stripTypeScriptTypes": true, "syncBuiltinESMExports": true,
	"enableCompileCache": true, "flushCompileCache": true, "getCompileCacheDir": true,
}

// unwrap removes the parentheses around an expression.
func (w *walker) unwrap(n *gotreesitter.Node) *gotreesitter.Node {
	for n != nil && w.kind(n) == "parenthesized_expression" {
		n = w.firstNamed(n)
	}
	return n
}

// access splits a.b and a["b"] into the object and the name of the property.
// The name is empty if it is not constant. The object is nil if n is not a
// property access.
func (w *walker) access(n *gotreesitter.Node) (object *gotreesitter.Node, name string) {
	switch w.kind(n) {
	case "member_expression", "nested_identifier":
		if p := w.field(n, "property"); p != nil {
			name = w.name(p)
		}
	case "subscript_expression":
		name, _ = w.constant(w.field(n, "index"))
	default:
		return nil, ""
	}
	return w.field(n, "object"), name
}

// outer returns the index in the path of the outermost parentheses around the
// node at index i, or i itself.
func (w *walker) outer(i int) int {
	for i > 0 && w.kind(w.path[i-1]) == "parenthesized_expression" {
		i--
	}
	return i
}

// accessed returns the property read from the node at index i of the path, and
// the index of that access. ok is false if the node is used in another way.
func (w *walker) accessed(i int) (name string, at int, ok bool) {
	i = w.outer(i)
	if i == 0 {
		return "", 0, false
	}
	object, name := w.access(w.path[i-1])
	if !same(object, w.path[i]) {
		return "", 0, false
	}
	return name, i - 1, true
}

// called reports whether the node at index i of the path is being called.
func (w *walker) called(i int) bool {
	i = w.outer(i)
	return i > 0 && w.kind(w.path[i-1]) == "call_expression" && same(w.field(w.path[i-1], "function"), w.path[i])
}

// inspected reports whether the node at index i of the path is only tested or
// compared, so that its value goes nowhere.
func (w *walker) inspected(i int) bool {
	i = w.outer(i)
	if i == 0 {
		return false
	}
	n, parent := w.path[i], w.path[i-1]
	switch w.kind(parent) {
	case "unary_expression", "expression_statement", "if_statement":
		return true
	case "ternary_expression":
		return same(w.field(parent, "condition"), n)
	case "binary_expression":
		operator := w.field(parent, "operator")
		if operator == nil {
			return false
		}
		switch w.text(operator) {
		case "&&":
			return same(w.field(parent, "left"), n)
		case "||", "??":
			return false
		}
		return true
	}
	return false
}

// moduleEscapes reports whether the CommonJS module object at index i of the
// path may be used to load modules.
func (w *walker) moduleEscapes(i int) bool {
	if w.inspected(i) {
		return false
	}
	name, at, ok := w.accessed(i)
	return !ok || !moduleInfo[name] && !w.inspected(at)
}

// requireEscapes does the same for a require function.
func (w *walker) requireEscapes(i int) bool {
	if w.inspected(i) || w.called(i) {
		return false
	}
	name, at, ok := w.accessed(i)
	if !ok {
		return true
	}
	switch name {
	case "resolve":
		return !w.called(at) && !w.inspected(at)
	case "main":
		return w.moduleEscapes(at)
	case "cache": // delete require.cache[id]
		_, entry, ok := w.accessed(at)
		return !ok || !w.inspected(entry)
	}
	return !w.inspected(at)
}

// globalEscapes reports the kind of loader read from the global object at index
// i of the path, or "" if there is none.
func (w *walker) globalEscapes(i int) ReasonKind {
	name, at, ok := w.accessed(i)
	if !ok {
		return w.globalPattern(i)
	}
	switch {
	case globalObjects[name]:
		return w.globalEscapes(at)
	case w.inspected(at):
	case name == "require", name == "module" && w.moduleEscapes(at):
		return RequireEscapes
	case name == "eval", name == "Function" && w.called(at):
		return CodeEval
	}
	return ""
}

// globalPattern handles const { require } = globalThis.
func (w *walker) globalPattern(i int) ReasonKind {
	i = w.outer(i)
	if i == 0 {
		return ""
	}
	var target *gotreesitter.Node
	switch parent := w.path[i-1]; w.kind(parent) {
	case "variable_declarator":
		target = w.field(parent, "name")
	case "assignment_expression":
		target = w.field(parent, "left")
	}
	if target == nil || w.kind(target) != "object_pattern" {
		return ""
	}
	var u use
	w.assign(&u, target, false)
	for _, m := range u.members {
		switch m.Name {
		case "require", "module":
			return RequireEscapes
		case "eval":
			return CodeEval
		}
	}
	return ""
}

// mention reports the identifier being visited if it is a loader used in a way
// that is not understood.
func (w *walker) mention(n *gotreesitter.Node, name string, s *scope) {
	i := len(w.path) - 1
	switch {
	case w.loaders[name]:
		if w.requireEscapes(i) {
			w.hazard(RequireEscapes, n, name, s)
		}
	case name == "module":
		property, at, ok := w.accessed(i)
		if ok && property == "require" && w.called(at) {
			return // module.require("x")
		}
		if ok && property == "parent" && !w.moduleEscapes(at) {
			return
		}
		if w.moduleEscapes(i) {
			w.hazard(RequireEscapes, n, name, s)
		}
	case name == "eval":
		if !w.inspected(i) || w.called(i) {
			w.hazard(CodeEval, n, name, s)
		}
	case globalObjects[name]:
		if kind := w.globalEscapes(i); kind != "" {
			w.hazard(kind, n, name, s)
		}
	}
}

// property reports accesses that reach a loader whatever the object is called.
func (w *walker) property(n *gotreesitter.Node, s *scope) {
	i := len(w.path) - 1
	switch _, name := w.access(n); name {
	case "mainModule":
		if w.moduleEscapes(i) {
			w.hazard(RequireEscapes, n, "", s)
		}
	case "getBuiltinModule": // may return node:module
		if !w.inspected(i) {
			w.hazard(RequireEscapes, n, "", s)
		}
	}
}

// importMeta checks a mention of import.meta.
func (w *walker) importMeta(n *gotreesitter.Node, s *scope) {
	if !strings.HasPrefix(w.text(n), "import") { // new.target
		return
	}
	i := len(w.path) - 1
	if w.inspected(i) {
		return
	}
	name, at, ok := w.accessed(i)
	if ok && name != "" && (name != "resolve" || w.called(at) || w.inspected(at)) {
		return
	}
	w.hazard(DynamicImport, n, "", s)
}

// makesLoader reports whether the declarator d, being visited, is
// "const name = createRequire(...)", the only use of createRequire that is
// followed. The variable must stay in the file.
func (w *walker) makesLoader(d *gotreesitter.Node) bool {
	name, value := w.field(d, "name"), w.field(d, "value")
	if name == nil || value == nil || w.kind(name) != "identifier" || w.kind(value) != "call_expression" {
		return false
	}
	if len(w.path) > 2 && w.kind(w.path[len(w.path)-3]) == "export_statement" {
		return false
	}
	callee := w.field(value, "function")
	if callee == nil {
		return false
	}
	switch w.kind(callee) {
	case "identifier":
	case "member_expression":
		callee = w.field(callee, "property")
	default:
		return false
	}
	if callee == nil || w.name(callee) != "createRequire" {
		return false
	}
	w.followed[line(callee)]++
	return true
}

// moduleHazards reports the uses of Node's own modules that load code. It runs
// before the members are deduplicated: two uses on a line count twice.
func (w *walker) moduleHazards(imp Import) []Reason {
	if imp.TypeOnly {
		return nil
	}
	var kind ReasonKind
	var loads func(string) bool
	switch strings.TrimPrefix(imp.Specifier, "node:") {
	case "module":
		kind, loads = RequireEscapes, func(name string) bool { return !nodeModuleInfo[name] }
	case "child_process":
		kind, loads = FileLoad, func(name string) bool { return name == "fork" }
	case "worker_threads":
		kind, loads = FileLoad, func(name string) bool { return name == "Worker" }
	default:
		return nil
	}
	var out []Reason
	if imp.WholeUse {
		out = append(out, Reason{kind, imp.Line})
	}
	followed := make(map[int]int)
	for _, m := range imp.Members {
		if !loads(m.Name) {
			continue
		}
		if m.Name == "createRequire" && followed[m.Line] < w.followed[m.Line] {
			followed[m.Line]++
			continue
		}
		out = append(out, Reason{kind, m.Line})
	}
	return slices.Compact(out)
}
