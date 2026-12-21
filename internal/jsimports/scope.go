package jsimports

// module is an import being collected. A require call is only a real import if
// its callee turns out not to be shadowed, which is known once the whole file
// has been read.
type module struct {
	imp    Import
	pos    uint32
	callee string // name that must resolve to the module loader; "" if always real
	scope  *scope
}

type bindingKind int

const (
	// localBinding is a name that has nothing to do with imports.
	localBinding bindingKind = iota
	// opaqueBinding is a variable with a value that is not followed.
	opaqueBinding
	// loaderBinding holds a function made by createRequire.
	loaderBinding
	// moduleBinding holds a module object, or one of its members.
	moduleBinding
)

type binding struct {
	kind   bindingKind
	mod    *module
	member string // "" for the module object itself
}

type scope struct {
	parent *scope
	fn     *scope // nearest scope that holds var declarations
	// names keeps every declaration of a name: "var x" may be repeated with
	// different imports, and all of them are possible values.
	names map[string][]binding
}

func newScope(parent *scope, function bool) *scope {
	s := &scope{parent: parent}
	if function || parent == nil {
		s.fn = s
	} else {
		s.fn = parent.fn
	}
	return s
}

func (s *scope) declare(name string, b binding) {
	if s.names == nil {
		s.names = make(map[string][]binding)
	}
	s.names[name] = append(s.names[name], b)
}

// lookup returns the bindings of name in the closest scope that declares it, or
// nil if it is a global. It is only valid once every name has been declared.
func (s *scope) lookup(name string) []binding {
	for ; s != nil; s = s.parent {
		if b := s.names[name]; b != nil {
			return b
		}
		// Drop empty scopes on the way: deep nesting would make every lookup slow.
		for s.parent != nil && s.parent.names == nil {
			s.parent = s.parent.parent
		}
	}
	return nil
}

type loaderState int

const (
	notLoader loaderState = iota
	isLoader
	maybeLoader
)

// loader tells whether name is a function that loads modules in this scope.
// "require" and "module" are loaders as globals.
func (s *scope) loader(name string) loaderState {
	bindings := s.lookup(name)
	if bindings == nil {
		return isLoader
	}
	state := notLoader
	for _, b := range bindings {
		switch b.kind {
		case loaderBinding:
			return isLoader
		case opaqueBinding, moduleBinding:
			state = maybeLoader
		}
	}
	return state
}
