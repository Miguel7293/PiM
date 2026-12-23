// Package checks holds the format of the PoM check catalog, the rules that
// reject an incomplete or unreviewed entry, and the function that decides the
// result of a check. It sends nothing: it only describes requests and judges
// summaries of their responses.
//
// The embedded catalog is empty until a person approves the first entry.
// README.md explains how an entry is reviewed.
package checks

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed catalog.json
var embedded []byte

// Placeholder is the only gap in a request. Fill replaces it with the marker
// of that request.
const Placeholder = "{{marker}}"

// Entry is one reviewed check. It is data, never a program, and it cannot say
// where the requests go: the route comes from the authorization.
type Entry struct {
	// ID is the code recorded in findings.Validation.Check.
	ID string `json:"id"`
	// Advisory is the GitHub advisory: "GHSA-...".
	Advisory  string `json:"advisory"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	// Versions are the exact versions that the check was reviewed for.
	Versions []string `json:"versions"`
	// Control shows how the application answers without the effect.
	Control Step `json:"control"`
	Check   Step `json:"check"`
	// ProvesReached says that the expected control response demonstrates that
	// the code of the package ran. Without it a check can never be refuted.
	ProvesReached bool `json:"proves_reached"`
	// Harmless explains why the check cannot damage the application.
	Harmless string   `json:"harmless"`
	Sources  []string `json:"sources"`
	// ReviewedBy is the person who approved the entry, and Reviewed the UTC day.
	ReviewedBy string `json:"reviewed_by"`
	Reviewed   string `json:"reviewed"`
}

// Step is a request and what is expected of its response.
type Step struct {
	Request Request `json:"request"`
	Expect  Expect  `json:"expect"`
}

// Request has no URL, host or path on purpose.
type Request struct {
	Method      string   `json:"method"`
	Headers     []Header `json:"headers,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
	Body        string   `json:"body,omitempty"`
}

// Header is a request header from the short list of allowed ones.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Presence says whether the marker must be in a response.
type Presence string

const (
	Present Presence = "present"
	Absent  Presence = "absent"
)

// Expect is what a response must look like.
type Expect struct {
	Statuses []int    `json:"statuses"`
	Marker   Presence `json:"marker"`
}

// AppliesTo reports whether the check was reviewed for exactly this version.
func (e Entry) AppliesTo(version string) bool { return slices.Contains(e.Versions, version) }

// Catalog is a validated set of entries. It is safe for concurrent use.
type Catalog struct {
	entries map[key]Entry
}

type key struct{ ecosystem, pkg, advisory string }

func newKey(ecosystem, pkg, advisory string) key {
	return key{ecosystem, pkg, strings.ToUpper(advisory)}
}

// Default returns the embedded catalog, the only one that PiM uses.
var Default = sync.OnceValues(func() (*Catalog, error) {
	return Parse(embedded)
})

// Parse reads a catalog and rejects it whole if any entry is not valid. It is
// not a way to load another catalog: a test checks that nothing else calls it.
func Parse(data []byte) (*Catalog, error) {
	return parse(data, time.Now())
}

func parse(data []byte, now time.Time) (*Catalog, error) {
	if err := checkDocument(data); err != nil {
		return nil, fmt.Errorf("decode check catalog: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	// The outer field hides the one of Entry, to tell false from missing.
	var entries []struct {
		Entry
		ProvesReached *bool `json:"proves_reached"`
	}
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode check catalog: %w", err)
	}

	c := &Catalog{entries: make(map[key]Entry, len(entries))}
	ids := make(map[string]bool, len(entries))
	for i, raw := range entries {
		e := raw.Entry
		fail := func(err error) (*Catalog, error) {
			return nil, fmt.Errorf("check catalog: entry %d (%q): %w", i, e.ID, err)
		}
		if raw.ProvesReached == nil {
			return fail(errors.New("proves_reached is missing"))
		}
		e.ProvesReached = *raw.ProvesReached
		if err := e.validate(); err != nil {
			return fail(err)
		}
		if e.Reviewed > now.UTC().Format(time.DateOnly) {
			return fail(errors.New("the review date is in the future"))
		}
		if ids[e.ID] {
			return fail(errors.New("duplicate ID"))
		}
		ids[e.ID] = true
		k := newKey(e.Ecosystem, e.Package, e.Advisory)
		if _, ok := c.entries[k]; ok {
			return fail(fmt.Errorf("duplicate %s for %s", e.Advisory, e.Package))
		}
		c.entries[k] = e
	}
	return c, nil
}

// Lookup returns a copy of the check for an advisory in a package. The case of
// the advisory does not matter. The caller must also ask AppliesTo.
//
// False means only that there is no reviewed check.
func (c *Catalog) Lookup(ecosystem, pkg, advisory string) (Entry, bool) {
	e, ok := c.entries[newKey(ecosystem, pkg, advisory)]
	if !ok {
		return Entry{}, false
	}
	return e.clone(), true
}

func (e Entry) clone() Entry {
	e.Versions = slices.Clone(e.Versions)
	e.Sources = slices.Clone(e.Sources)
	for _, s := range []*Step{&e.Control, &e.Check} {
		s.Request.Headers = slices.Clone(s.Request.Headers)
		s.Expect.Statuses = slices.Clone(s.Expect.Statuses)
	}
	return e
}

// markerPattern has only characters that no body format or header escapes.
var markerPattern = regexp.MustCompile(`^pim[0-9a-f]{32}$`)

// Markers are the two markers of a run. They differ because an application can
// keep what the control sent and repeat it later: only the marker of a request
// says that a response is an effect of that request.
type Markers struct {
	Control string `json:"control"`
	Check   string `json:"check"`
}

// NewMarkers returns random markers, to be used in a single run of a check.
func NewMarkers() (Markers, error) {
	control, err := newMarker()
	if err != nil {
		return Markers{}, err
	}
	check, err := newMarker()
	if err != nil {
		return Markers{}, err
	}
	m := Markers{Control: control, Check: check}
	return m, m.Validate()
}

// Validate rejects a missing or malformed marker, and two that are the same.
func (m Markers) Validate() error {
	if !markerPattern.MatchString(m.Control) || !markerPattern.MatchString(m.Check) {
		return errors.New("malformed marker")
	}
	if m.Control == m.Check {
		return errors.New("control and check have the same marker")
	}
	return nil
}

func newMarker() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate marker: %w", err)
	}
	return "pim" + hex.EncodeToString(b), nil
}

// Fill returns a copy of the request with the marker in place.
func (r Request) Fill(marker string) (Request, error) {
	if !markerPattern.MatchString(marker) {
		return Request{}, errors.New("malformed marker")
	}
	r.Body = strings.ReplaceAll(r.Body, Placeholder, marker)
	r.Headers = slices.Clone(r.Headers)
	for i := range r.Headers {
		r.Headers[i].Value = strings.ReplaceAll(r.Headers[i].Value, Placeholder, marker)
	}
	return r, nil
}
