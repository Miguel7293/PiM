package reporter

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// cssVars returns the custom properties of the :root block that follows
// marker in the report stylesheet.
func cssVars(t *testing.T, marker string) map[string]string {
	t.Helper()
	start := strings.Index(htmlSource, marker)
	if start < 0 {
		t.Fatalf("stylesheet has no %q", marker)
	}
	root := strings.Index(htmlSource[start:], ":root")
	if root < 0 {
		t.Fatalf("no :root after %q", marker)
	}
	body := htmlSource[start+root:]
	body = body[strings.Index(body, "{")+1 : strings.Index(body, "}")]
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`(--[\w-]+):\s*([^;]+);`).FindAllStringSubmatch(body, -1) {
		vars[m[1]] = strings.TrimSpace(m[2])
	}
	return vars
}

func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	if len(hex) != 7 || hex[0] != '#' {
		t.Fatalf("not a hex colour: %q", hex)
	}
	var lin [3]float64
	for i := range lin {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("not a hex colour: %q", hex)
		}
		c := float64(v) / 255
		if c <= 0.03928 {
			lin[i] = c / 12.92
		} else {
			lin[i] = math.Pow((c+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*lin[0] + 0.7152*lin[1] + 0.0722*lin[2]
}

func contrast(t *testing.T, a, b string) float64 {
	hi, lo := luminance(t, a), luminance(t, b)
	if lo > hi {
		hi, lo = lo, hi
	}
	return (hi + 0.05) / (lo + 0.05)
}

// themes returns the custom properties of each theme: light is the base
// :root block, dark and print override it.
func themes(t *testing.T) map[string]map[string]string {
	t.Helper()
	light := cssVars(t, "<style>")
	out := map[string]map[string]string{"light": light}
	for name, marker := range map[string]string{"dark": "prefers-color-scheme: dark", "print": "@media print"} {
		vars := map[string]string{}
		for k, v := range light {
			vars[k] = v
		}
		for k, v := range cssVars(t, marker) {
			vars[k] = v
		}
		out[name] = vars
	}
	return out
}

func TestTextContrast(t *testing.T) {
	text := []string{"--text", "--text-strong", "--text-secondary", "--muted", "--link", "--kev-text", "--model-text"}
	for name, vars := range themes(t) {
		for _, bg := range []string{"--surface", "--sunken"} {
			for _, fg := range text {
				if got := contrast(t, vars[fg], vars[bg]); got < 4.5 {
					t.Errorf("%s: %s on %s is %.2f:1, want >= 4.5:1", name, fg, bg, got)
				}
			}
		}
	}
}

func TestEverySeverityHasASquare(t *testing.T) {
	for name, vars := range themes(t) {
		for sev := range severityKeys {
			if vars["--"+severityClass(sev)] == "" {
				t.Errorf("%s: no colour for %s", name, sev)
			}
		}
	}
	for sev := range severityKeys {
		rule := ".sev." + severityClass(sev) + "::before { background: var(--" + severityClass(sev) + "); }"
		if !strings.Contains(htmlSource, rule) {
			t.Errorf("missing square rule %q", rule)
		}
	}
}

func TestSeverityColoursOnlyFillSquares(t *testing.T) {
	// Severity is a small square next to its label; a severity fill on any
	// other selector would turn a whole row or card that colour.
	for _, m := range regexp.MustCompile(`(?m)^([^{}\n]*)\{[^}]*background:\s*var\(--sev-`).FindAllStringSubmatch(htmlSource, -1) {
		if sel := strings.TrimSpace(m[1]); !strings.HasPrefix(sel, ".sev.") || !strings.HasSuffix(sel, "::before") {
			t.Errorf("rule %q fills with a severity colour outside a square", sel)
		}
	}
}
