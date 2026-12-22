// Package vulnfuncs says which exported functions of a package an advisory is
// about, from a small reviewed catalog embedded in the binary. It never uses the
// network.
//
// The catalog is partial by design. An advisory without an entry has not been
// reviewed or could not be sourced; it does not mean that the advisory has no
// vulnerable function. README.md has the rules for adding entries.
package vulnfuncs

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultExport is the name of the function when the module itself is what is
// called, as in sanitizeHtml(...). Package jsimports reports it the same way.
const DefaultExport = "default"

//go:embed catalog.json
var embedded []byte

// Entry is the reviewed knowledge about one advisory in one package.
type Entry struct {
	// ID is the GitHub advisory: "GHSA-4xc9-xhrj-v574".
	ID string `json:"id"`
	// Aliases are the CVE IDs of the same advisory.
	Aliases   []string `json:"aliases,omitempty"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	// Functions are all the exported functions that reach the flaw, in any
	// affected version. Some may not exist in the version in use.
	Functions []Function `json:"functions"`
	// Condition is a short code, such as "transform-tags", set when the flaw
	// needs a certain option or way of calling the function. It explains a
	// result; it must not change it.
	Condition string `json:"condition,omitempty"`
	// Sources are the https pages that name the functions.
	Sources []string `json:"sources"`
	// Reviewed is the day the sources were read: "2026-12-21".
	Reviewed string `json:"reviewed"`
}

// Function is an exported function as code imports it.
type Function struct {
	// Name is the exported member, or DefaultExport. It is the same member
	// whether it comes from the package or from one of its files, as in
	// require("lodash/fp").merge.
	Name string `json:"name"`
	// Subpaths are the modules that are this function: "lodash/merge". They
	// have no file extension, but code may import them with one.
	Subpaths []string `json:"subpaths,omitempty"`
}

// Catalog is a validated set of entries. It is safe for concurrent use.
type Catalog struct {
	entries map[key]Entry
}

type key struct{ ecosystem, pkg, id string }

// Default returns the embedded catalog.
var Default = sync.OnceValues(func() (*Catalog, error) {
	return Parse(embedded)
})

// Parse reads a catalog and rejects it whole if any entry is not valid.
func Parse(data []byte) (*Catalog, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var entries []Entry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode vulnerable function catalog: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode vulnerable function catalog: unexpected data after the entries")
	}
	if len(entries) == 0 {
		return nil, errors.New("vulnerable function catalog is empty")
	}

	c := &Catalog{entries: make(map[key]Entry, 2*len(entries))}
	for i, e := range entries {
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("vulnerable function catalog: entry %d (%q): %w", i, e.ID, err)
		}
		for _, id := range append([]string{e.ID}, e.Aliases...) {
			k := newKey(e.Ecosystem, e.Package, id)
			if _, ok := c.entries[k]; ok {
				return nil, fmt.Errorf("vulnerable function catalog: entry %d (%q): duplicate %s for %s", i, e.ID, id, e.Package)
			}
			c.entries[k] = e
		}
	}
	return c, nil
}

// Lookup returns a copy of the entry for an advisory, given by its ID or by an
// alias, in a package. The case of the ID does not matter.
//
// False means that the catalog has no entry. It does not mean that the package
// has no vulnerable function, so it must never be reported as "not affected".
func (c *Catalog) Lookup(ecosystem, pkg, id string) (Entry, bool) {
	e, ok := c.entries[newKey(ecosystem, pkg, id)]
	if !ok {
		return Entry{}, false
	}
	return e.clone(), true
}

func newKey(ecosystem, pkg, id string) key {
	return key{ecosystem, pkg, strings.ToUpper(id)}
}

func (e Entry) clone() Entry {
	e.Aliases = slices.Clone(e.Aliases)
	e.Sources = slices.Clone(e.Sources)
	e.Functions = slices.Clone(e.Functions)
	for i := range e.Functions {
		e.Functions[i].Subpaths = slices.Clone(e.Functions[i].Subpaths)
	}
	return e
}

var (
	ghsaPattern      = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	cvePattern       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	packagePattern   = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$`)
	namePattern      = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	subpathPattern   = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$`)
	extensionPattern = regexp.MustCompile(`\.[cm]?js$`)
	conditionPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

func (e Entry) validate() error {
	if !ghsaPattern.MatchString(e.ID) {
		return errors.New("malformed advisory ID")
	}
	for _, alias := range e.Aliases {
		if !cvePattern.MatchString(alias) {
			return fmt.Errorf("malformed alias %q", alias)
		}
	}
	if e.Ecosystem != "npm" {
		return fmt.Errorf("unsupported ecosystem %q", e.Ecosystem)
	}
	if !packagePattern.MatchString(e.Package) {
		return fmt.Errorf("malformed package %q", e.Package)
	}
	if err := e.validateFunctions(); err != nil {
		return err
	}
	if e.Condition != "" && !conditionPattern.MatchString(e.Condition) {
		return fmt.Errorf("malformed condition %q", e.Condition)
	}
	if len(e.Sources) == 0 {
		return errors.New("no sources")
	}
	for i, source := range e.Sources {
		u, err := url.Parse(source)
		if err != nil {
			return fmt.Errorf("malformed source: %w", err)
		}
		if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("source %q is not a plain https URL", source)
		}
		if slices.Contains(e.Sources[:i], source) {
			return fmt.Errorf("duplicate source %q", source)
		}
	}
	if _, err := time.Parse(time.DateOnly, e.Reviewed); err != nil {
		return fmt.Errorf("malformed review date: %w", err)
	}
	return nil
}

func (e Entry) validateFunctions() error {
	if len(e.Functions) == 0 {
		return errors.New("no functions")
	}
	names, subpaths := map[string]bool{}, map[string]bool{}
	for _, f := range e.Functions {
		if !namePattern.MatchString(f.Name) {
			return fmt.Errorf("malformed function name %q", f.Name)
		}
		if names[f.Name] {
			return fmt.Errorf("duplicate function %q", f.Name)
		}
		names[f.Name] = true
		for _, s := range f.Subpaths {
			rest, ok := strings.CutPrefix(s, e.Package)
			if !ok || !subpathPattern.MatchString(rest) {
				return fmt.Errorf("subpath %q is not a module of %s", s, e.Package)
			}
			if extensionPattern.MatchString(s) {
				return fmt.Errorf("subpath %q has a file extension", s)
			}
			if subpaths[s] {
				return fmt.Errorf("duplicate subpath %q", s)
			}
			subpaths[s] = true
		}
	}
	return nil
}
