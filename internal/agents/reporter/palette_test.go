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

func TestSeverityBadgeTextContrast(t *testing.T) {
	dark := cssVars(t, "<style>")
	themes := map[string]map[string]string{"dark": dark}
	for name, marker := range map[string]string{"light": "prefers-color-scheme: light", "print": "@media print"} {
		vars := map[string]string{}
		for k, v := range dark {
			vars[k] = v
		}
		for k, v := range cssVars(t, marker) {
			vars[k] = v
		}
		themes[name] = vars
	}
	// The text colour each badge rule uses: its own --sev-*-on if it has one.
	text := map[string]string{
		"--sev-critical": "--sev-critical-on",
		"--sev-high":     "--sev-on",
		"--sev-medium":   "--sev-on",
		"--sev-low":      "--sev-low-on",
		"--sev-unknown":  "--sev-on",
	}
	for name, vars := range themes {
		for bg, fg := range text {
			if got := contrast(t, vars[fg], vars[bg]); got < 4.5 {
				t.Errorf("%s: %s text on %s is %.2f:1, want >= 4.5:1", name, fg, bg, got)
			}
		}
		if got := contrast(t, "#ffffff", vars["--sev-none"]); got < 4.5 {
			t.Errorf("%s: white text on --sev-none is %.2f:1, want >= 4.5:1", name, got)
		}
	}
}

func TestSeverityColoursOnlyFillBadges(t *testing.T) {
	// A finding card carries its severity class for the border; the fill
	// must stay on the badge or the whole card turns the severity colour.
	for _, m := range regexp.MustCompile(`(?m)^([^{}\n]*)\{[^}]*background:\s*var\(--sev-`).FindAllStringSubmatch(htmlSource, -1) {
		if sel := strings.TrimSpace(m[1]); !strings.HasPrefix(sel, ".sev.") {
			t.Errorf("rule %q fills with a severity colour outside a badge", sel)
		}
	}
}
