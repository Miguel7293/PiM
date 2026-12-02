package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testHost = "127.0.0.1:8787"

// localRequest is a request as the server sees it when listening on testHost.
func localRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Host = testHost
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8787}
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
}

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// echoAPI stands in for the scan API: it reports that it was reached and
// reads the whole body, as a handler decoding JSON would.
var echoAPI = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if _, err := io.ReadAll(r.Body); err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	w.WriteHeader(http.StatusTeapot)
})

func serveLocal(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	newHandler(builtUI(), Config{Token: testToken, API: echoAPI}).ServeHTTP(rec, r)
	return rec
}

func authorized(r *http.Request) *http.Request {
	r.Header.Set("Authorization", "Bearer "+testToken)
	return r
}

func assertJSONError(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, status, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" || len(body) != 1 {
		t.Fatalf("body = %q, want {\"error\": ...}", rec.Body.String())
	}
}

func TestTokenRequiredForAPI(t *testing.T) {
	for name, header := range map[string]string{
		"missing":     "",
		"wrong":       "Bearer " + strings.Repeat("0", len(testToken)),
		"prefix":      "Bearer " + testToken[:10],
		"no scheme":   testToken,
		"basic":       "Basic " + testToken,
		"extra space": "Bearer  " + testToken,
	} {
		t.Run(name, func(t *testing.T) {
			r := localRequest(http.MethodGet, "/api/scans", nil)
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			rec := serveLocal(t, r)
			assertJSONError(t, rec, http.StatusUnauthorized)
			if rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Error("missing WWW-Authenticate")
			}
		})
	}
	for _, target := range []string{"/api/scans", "/api", "/api/anything"} {
		if rec := serveLocal(t, authorized(localRequest(http.MethodGet, target, nil))); rec.Code != http.StatusTeapot {
			t.Fatalf("%s with token = %d, want the API handler", target, rec.Code)
		}
	}
	r := localRequest(http.MethodGet, "/api/scans", nil)
	r.Header.Set("Authorization", "bearer "+testToken)
	if rec := serveLocal(t, r); rec.Code != http.StatusTeapot {
		t.Fatalf("lower-case scheme = %d", rec.Code)
	}
}

func TestEmptyTokenRejectsEverything(t *testing.T) {
	rec := httptest.NewRecorder()
	r := localRequest(http.MethodGet, "/api/scans", nil)
	r.Header.Set("Authorization", "Bearer ")
	newHandler(builtUI(), Config{API: echoAPI}).ServeHTTP(rec, r)
	assertJSONError(t, rec, http.StatusUnauthorized)
}

func TestNoTokenForHealthAndUI(t *testing.T) {
	for _, target := range []string{"/healthz", "/", "/findings", "/assets/index-abc12.js"} {
		if rec := serveLocal(t, localRequest(http.MethodGet, target, nil)); rec.Code != http.StatusOK {
			t.Errorf("%s = %d, want 200 without token", target, rec.Code)
		}
	}
}

func TestHostValidation(t *testing.T) {
	for _, host := range []string{"evil.example:8787", "127.0.0.1:9999", "localhost", "127.0.0.1", "attacker.localhost:8787", "0.0.0.0:8787", ""} {
		t.Run(host, func(t *testing.T) {
			for _, target := range []string{"/api/scans", "/healthz", "/"} {
				r := authorized(localRequest(http.MethodGet, target, nil))
				r.Host = host
				assertJSONError(t, serveLocal(t, r), http.StatusForbidden)
			}
		})
	}
	for _, host := range []string{"127.0.0.1:8787", "localhost:8787", "LOCALHOST:8787", "[::1]:8787"} {
		r := authorized(localRequest(http.MethodGet, "/api/scans", nil))
		r.Host = host
		if rec := serveLocal(t, r); rec.Code != http.StatusTeapot {
			t.Errorf("host %s = %d, want allowed", host, rec.Code)
		}
	}
	// Without the listener address the port cannot be checked: refuse.
	rec := httptest.NewRecorder()
	r := authorized(httptest.NewRequest(http.MethodGet, "/api/scans", nil))
	r.Host = testHost
	newHandler(builtUI(), Config{Token: testToken, API: echoAPI}).ServeHTTP(rec, r)
	assertJSONError(t, rec, http.StatusForbidden)
}

func TestOriginValidation(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"other origin":     {"Origin": "http://evil.example"},
		"other port":       {"Origin": "http://127.0.0.1:9999"},
		"https":            {"Origin": "https://" + testHost},
		"null":             {"Origin": "null"},
		"cross-site fetch": {"Sec-Fetch-Site": "cross-site"},
		"same-site fetch":  {"Sec-Fetch-Site": "same-site"},
	} {
		t.Run(name, func(t *testing.T) {
			r := authorized(localRequest(http.MethodPost, "/api/scans", strings.NewReader(`{}`)))
			for k, v := range headers {
				r.Header.Set(k, v)
			}
			assertJSONError(t, serveLocal(t, r), http.StatusForbidden)
		})
	}
	r := authorized(localRequest(http.MethodPost, "/api/scans", strings.NewReader(`{}`)))
	r.Header.Set("Origin", "http://"+testHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := serveLocal(t, r); rec.Code != http.StatusTeapot {
		t.Fatalf("same origin = %d, want allowed", rec.Code)
	}
}

func TestBodyLimit(t *testing.T) {
	big := strings.Repeat("x", 64<<10+1)
	assertJSONError(t, serveLocal(t, authorized(localRequest(http.MethodPost, "/api/scans", strings.NewReader(big)))), http.StatusRequestEntityTooLarge)

	// Unknown length: the reader itself stops at the limit.
	r := authorized(localRequest(http.MethodPost, "/api/scans", io.NopCloser(strings.NewReader(big))))
	r.ContentLength = -1
	assertJSONError(t, serveLocal(t, r), http.StatusRequestEntityTooLarge)

	ok := authorized(localRequest(http.MethodPost, "/api/scans", strings.NewReader(strings.Repeat("x", 64<<10))))
	if rec := serveLocal(t, ok); rec.Code != http.StatusTeapot {
		t.Fatalf("body at the limit = %d", rec.Code)
	}
}

func TestAPIWithoutHandlerIsJSON404(t *testing.T) {
	rec := httptest.NewRecorder()
	newHandler(builtUI(), Config{Token: testToken}).ServeHTTP(rec, authorized(localRequest(http.MethodGet, "/api/scans", nil)))
	assertJSONError(t, rec, http.StatusNotFound)
}

func TestServerTimeouts(t *testing.T) {
	s := mustServer(t, "", Config{})
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 || s.MaxHeaderBytes == 0 {
		t.Fatalf("server without limits: %+v", s)
	}
}
