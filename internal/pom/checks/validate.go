package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Miguel7293/PiM/internal/findings"
)

const (
	maxCatalog  = 1 << 20
	maxDepth    = 8
	maxPackage  = 214
	maxVersions = 200
	maxVersion  = 64
	maxHeader   = 256
	maxBody     = 4 << 10
	maxStatuses = 8
	maxHarmless = 1000
	maxSources  = 10
	maxSource   = 500
	maxReviewer = 100
)

var (
	allowedHeaders      = []string{"Accept", "Accept-Language", "User-Agent"}
	allowedContentTypes = []string{"application/json", "application/x-www-form-urlencoded", "text/plain"}

	fieldPattern    = regexp.MustCompile(`^[a-z_]+$`)
	advisoryPattern = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	packagePattern  = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$`)
	versionPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

// checkDocument rejects what encoding/json would accept silently: repeated
// fields, names in another case, empty values and invalid UTF-8.
func checkDocument(data []byte) error {
	if len(data) > maxCatalog {
		return fmt.Errorf("larger than %d bytes", maxCatalog)
	}
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkValue(dec, "catalog", 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the entries")
	}
	return nil
}

func checkValue(dec *json.Decoder, name string, depth int) error {
	if depth > maxDepth {
		return errors.New("too many nested values")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	empty := false
	switch token {
	case nil, "":
		empty = true
	case json.Delim('['):
		// Only the catalog itself may have nothing inside.
		empty = depth > 0 && !dec.More()
		for dec.More() {
			if err := checkValue(dec, name, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			field, _ := token.(string)
			if !fieldPattern.MatchString(field) {
				return fmt.Errorf("unknown field %q", field)
			}
			if seen[field] {
				return fmt.Errorf("repeated field %q", field)
			}
			seen[field] = true
			if err := checkValue(dec, field, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		empty = len(seen) == 0
	}
	if empty {
		return fmt.Errorf("%s is empty", name)
	}
	return nil
}

// validate checks everything that does not depend on the clock.
func (e Entry) validate() error {
	if !validID(e.ID) {
		return errors.New("malformed ID")
	}
	if !advisoryPattern.MatchString(e.Advisory) {
		return errors.New("malformed advisory")
	}
	if e.Ecosystem != "npm" {
		return fmt.Errorf("unsupported ecosystem %q", e.Ecosystem)
	}
	if len(e.Package) > maxPackage || !packagePattern.MatchString(e.Package) {
		return errors.New("malformed package")
	}
	if len(e.Versions) == 0 || len(e.Versions) > maxVersions {
		return fmt.Errorf("versions must have between 1 and %d elements", maxVersions)
	}
	for i, v := range e.Versions {
		if len(v) > maxVersion || !versionPattern.MatchString(v) {
			return errors.New("malformed version")
		}
		if slices.Contains(e.Versions[:i], v) {
			return fmt.Errorf("duplicate version %q", v)
		}
	}
	if err := e.validateSteps(); err != nil {
		return err
	}
	if err := validateText(e.Harmless, maxHarmless); err != nil {
		return fmt.Errorf("harmless: %w", err)
	}
	if err := validateSources(e.Sources); err != nil {
		return err
	}
	if err := validateText(e.ReviewedBy, maxReviewer); err != nil {
		return fmt.Errorf("reviewed_by: %w", err)
	}
	if _, err := time.Parse(time.DateOnly, e.Reviewed); err != nil {
		return errors.New("malformed review date")
	}
	return nil
}

// validID uses the rule of findings, where the ID ends up.
func validID(id string) bool {
	return id != "" && findings.Validation{Result: findings.Confirmed, Check: id}.Validate() == nil
}

func (e Entry) validateSteps() error {
	if err := e.Control.validate(); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if err := e.Check.validate(); err != nil {
		return fmt.Errorf("check: %w", err)
	}
	if e.Check.Request.placeholders() == 0 {
		return errors.New("check: the request does not carry the marker")
	}
	if reflect.DeepEqual(e.Control.Request, e.Check.Request) {
		return errors.New("control and check are the same request")
	}
	// An application that answers every request with the same page would meet
	// these expectations without ever running the package.
	if e.Control.Expect.Marker == Absent {
		if e.Check.Expect.Marker == Absent {
			return errors.New("control and check both expect no marker")
		}
		if e.ProvesReached {
			return errors.New("proves_reached requires a control response with the marker")
		}
	}
	return nil
}

func (s Step) validate() error {
	if err := s.Request.validate(); err != nil {
		return err
	}
	if len(s.Expect.Statuses) == 0 || len(s.Expect.Statuses) > maxStatuses {
		return fmt.Errorf("statuses must have between 1 and %d elements", maxStatuses)
	}
	for i, status := range s.Expect.Statuses {
		if status < 200 || status > 599 {
			return fmt.Errorf("invalid status %d", status)
		}
		if slices.Contains(s.Expect.Statuses[:i], status) {
			return fmt.Errorf("duplicate status %d", status)
		}
	}
	switch s.Expect.Marker {
	case Absent:
	case Present:
		if s.Request.placeholders() == 0 {
			return errors.New("expects a marker that the request does not carry")
		}
	default:
		return errors.New("marker must be present or absent")
	}
	return nil
}

func (r Request) validate() error {
	switch r.Method {
	case "GET":
		if r.ContentType != "" || r.Body != "" {
			return errors.New("a GET request has no content type or body")
		}
	case "POST":
		if !slices.Contains(allowedContentTypes, r.ContentType) {
			return errors.New("content type not allowed")
		}
		if err := validateBody(r.Body); err != nil {
			return err
		}
	default:
		return errors.New("method must be GET or POST")
	}
	for i, h := range r.Headers {
		if !slices.Contains(allowedHeaders, h.Name) {
			return fmt.Errorf("header %q not allowed", h.Name)
		}
		if slices.ContainsFunc(r.Headers[:i], func(o Header) bool { return o.Name == h.Name }) {
			return fmt.Errorf("duplicate header %q", h.Name)
		}
		if err := validateText(h.Value, maxHeader); err != nil {
			return fmt.Errorf("header %s: %w", h.Name, err)
		}
		if strings.ContainsFunc(h.Value, func(c rune) bool { return c > unicode.MaxASCII }) {
			return fmt.Errorf("header %s: only ASCII is allowed", h.Name)
		}
	}
	if r.placeholders() > 1 {
		return errors.New("more than one marker")
	}
	if r.count("{{") != r.placeholders() {
		return fmt.Errorf("unknown placeholder: only %s is allowed", Placeholder)
	}
	return nil
}

func (r Request) placeholders() int { return r.count(Placeholder) }

func (r Request) count(s string) int {
	n := strings.Count(r.Body, s)
	for _, h := range r.Headers {
		n += strings.Count(h.Value, s)
	}
	return n
}

func validateBody(body string) error {
	if body == "" || len(body) > maxBody {
		return fmt.Errorf("body must have between 1 and %d bytes", maxBody)
	}
	if strings.ContainsFunc(body, func(c rune) bool { return !strings.ContainsRune("\t\r\n", c) && hidden(c) }) {
		return errors.New("body has characters that a reviewer cannot see")
	}
	return nil
}

func validateText(s string, limit int) error {
	switch {
	case strings.TrimSpace(s) == "":
		return errors.New("empty text")
	case len(s) > limit:
		return fmt.Errorf("longer than %d bytes", limit)
	case s != strings.TrimSpace(s) || strings.ContainsFunc(s, hidden):
		return errors.New("must be one line of visible text")
	}
	return nil
}

// hidden includes the replacement character, which is what encoding/json leaves
// in place of a broken escape sequence.
func hidden(c rune) bool { return !unicode.IsPrint(c) || c == utf8.RuneError }

func validateSources(sources []string) error {
	if len(sources) == 0 || len(sources) > maxSources {
		return fmt.Errorf("sources must have between 1 and %d elements", maxSources)
	}
	for i, source := range sources {
		if err := validateText(source, maxSource); err != nil {
			return fmt.Errorf("source: %w", err)
		}
		u, err := url.Parse(source)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("source is not a plain https URL")
		}
		if slices.Contains(sources[:i], source) {
			return errors.New("duplicate source")
		}
	}
	return nil
}
