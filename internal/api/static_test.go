package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

const testIndex = `<!doctype html><title>PiM</title><div id="root"></div>`

func builtUI() fstest.MapFS {
	return fstest.MapFS{
		".keep":                 {Data: nil},
		"index.html":            {Data: []byte(testIndex)},
		"favicon.svg":           {Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
		"assets/index-abc12.js": {Data: []byte(`console.log("pim")`)},
	}
}

func get(t *testing.T, h http.Handler, method, target string) (*http.Response, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, localRequest(method, target, nil))
	resp := rec.Result()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

func TestUIServesIndexAndSPAFallback(t *testing.T) {
	h := newHandler(builtUI(), Config{})
	for _, target := range []string{"/", "/index.html", "/findings", "/scans/new", "/paths?x=1"} {
		t.Run(target, func(t *testing.T) {
			resp, body := get(t, h, http.MethodGet, target)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if body != testIndex {
				t.Errorf("body = %q, want index.html", body)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("Content-Type = %q, want text/html", ct)
			}
			if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
				t.Errorf("Cache-Control = %q, want no-cache", cc)
			}
		})
	}
}

func TestUIServesAssets(t *testing.T) {
	h := newHandler(builtUI(), Config{})
	resp, body := get(t, h, http.MethodGet, "/assets/index-abc12.js")
	if resp.StatusCode != http.StatusOK || body != `console.log("pim")` {
		t.Fatalf("status = %d body = %q, want the asset", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("Content-Type = %q, want javascript", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("Cache-Control = %q, want immutable for hashed assets", cc)
	}

	resp, _ = get(t, h, http.MethodGet, "/favicon.svg")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("favicon status = %d, want 200", resp.StatusCode)
	}
}

func TestUINotFound(t *testing.T) {
	h := newHandler(builtUI(), Config{})
	for _, target := range []string{"/.keep", "/assets/missing.js", "/missing.css", "/healthz/x"} {
		t.Run(target, func(t *testing.T) {
			if resp, _ := get(t, h, http.MethodGet, target); resp.StatusCode != http.StatusNotFound {
				t.Errorf("status = %d, want 404", resp.StatusCode)
			}
		})
	}
}

func TestUINotBuilt(t *testing.T) {
	for name, ui := range map[string]fstest.MapFS{
		"only keep file": {".keep": {Data: nil}},
		"nil FS":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHandler(nil, Config{})
			if ui != nil {
				h = newHandler(ui, Config{})
			}
			for _, target := range []string{"/", "/findings"} {
				resp, body := get(t, h, http.MethodGet, target)
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Errorf("%s status = %d, want 503", target, resp.StatusCode)
				}
				if !strings.Contains(body, `ejecuta "npm run build" en web/`) {
					t.Errorf("%s body = %q, want build instructions", target, body)
				}
			}
		})
	}
}

func TestHealthzUnchangedWithUI(t *testing.T) {
	resp, body := get(t, newHandler(builtUI(), Config{}), http.MethodGet, "/healthz")
	if resp.StatusCode != http.StatusOK || body != `{"status":"ok"}` {
		t.Fatalf("status = %d body = %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := newHandler(builtUI(), Config{})
	for _, tt := range []struct{ method, target string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/findings"},
		{http.MethodGet, "/assets/index-abc12.js"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/missing.js"},
		{http.MethodPost, "/healthz"},
	} {
		t.Run(tt.method+tt.target, func(t *testing.T) {
			resp, _ := get(t, h, tt.method, tt.target)
			want := map[string]string{
				"X-Content-Type-Options": "nosniff",
				"Referrer-Policy":        "no-referrer",
				"X-Frame-Options":        "DENY",
			}
			for header, value := range want {
				if got := resp.Header.Get(header); got != value {
					t.Errorf("%s = %q, want %q", header, got, value)
				}
			}
			csp := resp.Header.Get("Content-Security-Policy")
			if !strings.HasPrefix(csp, "default-src 'self';") {
				t.Errorf("CSP = %q, want default-src 'self' first", csp)
			}
			if strings.Contains(csp, "http") || strings.Contains(csp, "*") || strings.Contains(csp, "unsafe") {
				t.Errorf("CSP = %q allows other origins or unsafe sources", csp)
			}
		})
	}
}

func TestNewServerServesEmbeddedUI(t *testing.T) {
	// Passes whether or not web/dist has been built.
	resp, body := get(t, mustServer(t, "", Config{}).Handler, http.MethodGet, "/findings")
	switch resp.StatusCode {
	case http.StatusOK:
		if !strings.Contains(body, `<div id="root">`) {
			t.Errorf("built UI body = %q, want the app shell", body)
		}
	case http.StatusServiceUnavailable:
		if !strings.Contains(body, "npm run build") {
			t.Errorf("unbuilt UI body = %q, want build instructions", body)
		}
	default:
		t.Fatalf("status = %d, want 200 or 503", resp.StatusCode)
	}
}
