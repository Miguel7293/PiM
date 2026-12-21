package findings

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// UsageState says how the scanned project relates to the vulnerable code.
type UsageState string

const (
	FunctionUsed  UsageState = "function_used"
	PackageUsed   UsageState = "package_used"
	ViaDependency UsageState = "via_dependency"
	// NotFound means only that the search saw no use. It does not mean "not
	// vulnerable": dynamic loading, reflection or generated code can hide one.
	NotFound UsageState = "not_found"
	// UsageUnknown means the search could not be done; Reason says why.
	UsageUnknown UsageState = "unknown"
)

// MaxUsageLocations is how many locations a Set keeps per finding.
const MaxUsageLocations = 20

// Usage records whether the project uses the vulnerable package or function.
// It is informative: it changes neither a finding's status nor its priority,
// and a NotFound state does not mean that the project is not vulnerable.
type Usage struct {
	State UsageState `json:"state"`
	// Function is the vulnerable function seen or searched for.
	Function string `json:"function,omitempty"`
	// Via is the direct dependency that brings the package in.
	Via       string          `json:"via,omitempty"`
	Locations []UsageLocation `json:"locations,omitempty"`
	// LocationsTotal is the number of locations found when Locations holds
	// only some of them, and zero when it holds them all.
	LocationsTotal int `json:"locations_total,omitempty"`
	// Reason is a short stable code such as "parse_error", never a sentence.
	Reason string `json:"reason,omitempty"`
}

// UsageLocation points at a line of the target. It never carries source code.
type UsageLocation struct {
	// File is relative to the target and separated by "/".
	File string `json:"file"`
	Line int    `json:"line"`
}

var reasonCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Validate checks the fields each state requires and that every location is a
// relative path with a line. Errors do not quote paths.
func (u Usage) Validate() error {
	hasLocations := len(u.Locations) > 0
	switch u.State {
	case FunctionUsed:
		if strings.TrimSpace(u.Function) == "" || !hasLocations {
			return fmt.Errorf("usage: %s requires a function and a location", u.State)
		}
	case PackageUsed:
		if !hasLocations {
			return fmt.Errorf("usage: %s requires a location", u.State)
		}
	case ViaDependency:
		if strings.TrimSpace(u.Via) == "" || !hasLocations {
			return fmt.Errorf("usage: %s requires via and a location", u.State)
		}
	case NotFound:
		if hasLocations {
			return fmt.Errorf("usage: %s cannot have locations", u.State)
		}
	case UsageUnknown:
		if u.Reason == "" {
			return fmt.Errorf("usage: %s requires a reason", u.State)
		}
	default:
		return fmt.Errorf("usage: invalid state %q", u.State)
	}
	if u.Reason != "" && !reasonCode.MatchString(u.Reason) {
		return fmt.Errorf("usage: reason must be a short snake_case code")
	}
	if u.LocationsTotal != 0 && (!hasLocations || u.LocationsTotal <= len(u.Locations)) {
		return fmt.Errorf("usage: locations total must exceed the listed locations")
	}
	for i, l := range u.Locations {
		if l.Line < 1 {
			return fmt.Errorf("usage: location %d: line must be at least 1", i)
		}
		if err := validateRelative(l.File); err != nil {
			return fmt.Errorf("usage: location %d: %w", i, err)
		}
	}
	return nil
}

// validateRelative applies the same rules on every OS, unlike path/filepath,
// because a stored scan may be read on another system.
func validateRelative(file string) error {
	switch {
	case file == "":
		return fmt.Errorf("file is empty")
	case strings.Contains(file, `\`):
		return fmt.Errorf("file must use / as separator")
	case strings.HasPrefix(file, "/"), hasDrive(file):
		return fmt.Errorf("file must be relative to the target")
	case slices.Contains(strings.Split(file, "/"), ".."):
		return fmt.Errorf("file must not contain ..")
	case strings.ContainsFunc(file, unicode.IsControl):
		return fmt.Errorf("file contains control characters")
	}
	return nil
}

func hasDrive(file string) bool {
	return len(file) >= 2 && file[1] == ':' && (file[0]|0x20 >= 'a' && file[0]|0x20 <= 'z')
}

// cloneUsage returns an independent copy with unique locations sorted by file
// and line, cut to MaxUsageLocations.
func cloneUsage(u *Usage) *Usage {
	if u == nil {
		return nil
	}
	c := *u
	c.Locations = slices.Clone(u.Locations)
	slices.SortFunc(c.Locations, func(a, b UsageLocation) int {
		if n := strings.Compare(a.File, b.File); n != 0 {
			return n
		}
		return a.Line - b.Line
	})
	c.Locations = slices.Compact(c.Locations)
	if len(c.Locations) > MaxUsageLocations {
		c.LocationsTotal = c.total()
		c.Locations = slices.Clone(c.Locations[:MaxUsageLocations])
	}
	return &c
}

func (u Usage) total() int { return max(u.LocationsTotal, len(u.Locations)) }

// usageRank orders states by what they prove. UsageUnknown outranks NotFound so
// that an incomplete search is never reported as a clean one.
var usageRank = map[UsageState]int{FunctionUsed: 5, PackageUsed: 4, ViaDependency: 3, UsageUnknown: 2, NotFound: 1}

// mergeUsage picks one of two normalized usages whole, since mixing the fields
// of two searches could describe something neither saw. The higher rank wins,
// then more locations, then JSON order, so the result does not depend on which
// agent came first.
func mergeUsage(a, b *Usage) *Usage {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case usageRank[a.State] != usageRank[b.State]:
		if usageRank[a.State] > usageRank[b.State] {
			return a
		}
		return b
	case a.total() != b.total():
		if a.total() > b.total() {
			return a
		}
		return b
	}
	dataA, _ := json.Marshal(a)
	dataB, _ := json.Marshal(b)
	if string(dataA) <= string(dataB) {
		return a
	}
	return b
}
