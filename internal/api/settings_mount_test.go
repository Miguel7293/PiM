package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var settingsStub = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusAccepted)
})

func serveWithSettings(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	newHandler(builtUI(), Config{Token: testToken, API: echoAPI, Settings: settingsStub}).ServeHTTP(rec, r)
	return rec
}

func TestSettingsRoutesAreGuarded(t *testing.T) {
	for _, target := range []string{"/api/settings", "/api/settings/models", "/api/settings/secrets/NVD_API_KEY"} {
		assertJSONError(t, serveWithSettings(localRequest(http.MethodPut, target, strings.NewReader(`{}`))), http.StatusUnauthorized)

		r := authorized(localRequest(http.MethodPut, target, strings.NewReader(`{}`)))
		r.Host = "evil.example:8787"
		assertJSONError(t, serveWithSettings(r), http.StatusForbidden)

		r = authorized(localRequest(http.MethodPut, target, strings.NewReader(`{}`)))
		r.Header.Set("Origin", "http://evil.example")
		assertJSONError(t, serveWithSettings(r), http.StatusForbidden)

		if rec := serveWithSettings(authorized(localRequest(http.MethodPut, target, strings.NewReader(`{}`)))); rec.Code != http.StatusAccepted {
			t.Fatalf("%s with token = %d, want the settings handler", target, rec.Code)
		}
	}
	for _, target := range []string{"/api/scans", "/api/settingsx"} {
		if rec := serveWithSettings(authorized(localRequest(http.MethodGet, target, nil))); rec.Code != http.StatusTeapot {
			t.Fatalf("%s = %d, want the scan API", target, rec.Code)
		}
	}
}
