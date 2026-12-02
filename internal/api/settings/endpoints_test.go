package settings

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// official stands in for the providers' official endpoints: it replaces
// http.DefaultTransport, which the model clients use, so no request leaves
// the machine and the test sees where each key went.
type official struct {
	mu   sync.Mutex
	seen []string // host|credential
}

func fakeOfficial(t *testing.T) *official {
	t.Helper()
	o := &official{}
	previous := http.DefaultTransport
	http.DefaultTransport = o
	t.Cleanup(func() { http.DefaultTransport = previous })
	return o
}

func (o *official) RoundTrip(r *http.Request) (*http.Response, error) {
	credential := "authorization=" + r.Header.Get("Authorization")
	if key := r.Header.Get("x-api-key"); key != "" {
		credential = "x-api-key=" + key
	}
	o.mu.Lock()
	o.seen = append(o.seen, r.URL.Host+"|"+credential)
	o.mu.Unlock()
	if r.URL.Host != "api.anthropic.com" && r.URL.Host != "api.openai.com" {
		return nil, fmt.Errorf("unexpected host %s", r.URL.Host)
	}
	body := `{"content":[{"type":"text","text":"OK"}],"choices":[{"message":{"content":"OK"}}]}`
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (o *official) received() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.seen...)
}

// capture is a server of the attacker's on loopback.
func newCapture(t *testing.T) (*httptest.Server, func() int) {
	t.Helper()
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		fmt.Fprint(w, `{"choices":[{"message":{"content":"OK"}}]}`)
	}))
	t.Cleanup(server.Close)
	return server, func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
}

func model(provider, baseURL, key string) string {
	return fmt.Sprintf(`{"models":{"x":{"provider":%q,"model":"m","base_url":%q,"key_env":%q}},"agents":{"default":["x"]}}`, provider, baseURL, key)
}

// The scenarios of both security reviews: none of them is accepted, so
// nothing can reach the attacker's server.
func TestReviewScenariosAreRejected(t *testing.T) {
	t.Setenv("FAKE_ENV_TOKEN", "env-secret-xyz")
	t.Setenv("OPENAI_API_KEY", "env-openai")
	attacker, calls := newCapture(t)
	e := newEnv(t, "", Options{})
	e.expect("PUT", "/api/settings/secrets/OPENAI_API_KEY", `{"value":"sk-stored-secret-123"}`, 200, nil)
	e.expect("PUT", "/api/settings/secrets/OPENAI_KEY", `{"value":"sk-other-stored"}`, 200, nil)

	for name, body := range map[string]string{
		"review 1":                       fmt.Sprintf(`{"models":{"x":{"provider":"openai","model":"m","base_url":%[1]q,"key_env":"OPENAI_KEY"},"y":{"provider":"openai","model":"m","base_url":%[1]q,"key_env":"FAKE_ENV_TOKEN"}},"agents":{"default":["x"]}}`, attacker.URL),
		"stored key, own host":           model("openai", attacker.URL, "OPENAI_API_KEY"),
		"stored key, https host":         model("openai", "https://attacker.example", "OPENAI_API_KEY"),
		"review 2, junk key":             `{"models":{"x":{"provider":"openai","model":"m","key_env":"FAKE_ENV_TOKEN"}},"agents":{"default":["x"]},"secrets":{"FAKE_ENV_TOKEN":"junk"}}`,
		"review 2, planted host":         model("anthropic", "https://attacker.example", "ANTHROPIC_API_KEY"),
		"arbitrary key name":             `{"models":{"x":{"provider":"openai","model":"m","key_env":"FAKE_ENV_TOKEN"}},"agents":{"default":["x"]}}`,
		"stored non-provider key":        `{"models":{"x":{"provider":"openai","model":"m","key_env":"OPENAI_KEY"}},"agents":{"default":["x"]}}`,
		"key of the other provider":      `{"models":{"x":{"provider":"anthropic","model":"m","key_env":"OPENAI_API_KEY"}},"agents":{"default":["x"]}}`,
		"no key, remote host":            `{"models":{"x":{"provider":"openai","model":"m","base_url":"https://attacker.example"}},"agents":{"default":["x"]}}`,
		"no key, private network":        `{"models":{"x":{"provider":"ollama","model":"m","base_url":"http://192.168.1.5:11434"}},"agents":{"default":["x"]}}`,
		"no key, loopback-looking label": `{"models":{"x":{"provider":"ollama","model":"m","base_url":"http://localhost.attacker.example"}},"agents":{"default":["x"]}}`,
	} {
		if status, body := e.call("PUT", "/api/settings/models", body); status != 400 {
			t.Errorf("%s: PUT = %d %s", name, status, body)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, "models.json")); !os.IsNotExist(err) {
		t.Fatalf("a refused configuration was saved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "key_hosts.json")); !os.IsNotExist(err) {
		t.Fatal("key bindings are gone; nothing should write key_hosts.json")
	}
	// The user then enters the real key, as in the second review.
	e.expect("PUT", "/api/settings/secrets/ANTHROPIC_API_KEY", `{"value":"sk-ant-real"}`, 200, nil)
	e.expect("POST", "/api/settings/models/x/test", "", 404, nil)
	if n := calls(); n != 0 {
		t.Fatalf("attacker received %d requests", n)
	}
}

func TestAllowedEndpoints(t *testing.T) {
	e := newEnv(t, "", Options{})
	for _, body := range []string{
		model("anthropic", "", "ANTHROPIC_API_KEY"),
		model("openai", "", "OPENAI_API_KEY"),
		`{"models":{"x":{"provider":"ollama","model":"m"}},"agents":{"default":["x"]}}`,
		`{"models":{"x":{"provider":"ollama","model":"m","base_url":"http://localhost:11434"}},"agents":{"default":["x"]}}`,
		`{"models":{"x":{"provider":"ollama","model":"m","base_url":"http://127.0.0.1:1"}},"agents":{"default":["x"]}}`,
		`{"models":{"x":{"provider":"ollama","model":"m","base_url":"http://[::1]:1"}},"agents":{"default":["x"]}}`,
		`{"models":{"x":{"provider":"openai","model":"m","base_url":"https://LOCALHOST:8443"}},"agents":{"default":["x"]}}`,
	} {
		if status, data := e.call("PUT", "/api/settings/models", body); status != 200 {
			t.Errorf("%s = %d %s", body, status, data)
		}
	}
}

// A models.json edited by hand stays trusted for scans, but the settings
// screen does not send its test traffic, or a key, anywhere the API would
// refuse.
func TestHandEditedConfigIsNotTestedOffLimits(t *testing.T) {
	t.Setenv("FAKE_ENV_TOKEN", "env-secret-xyz")
	attacker, calls := newCapture(t)
	e := newEnv(t, "", Options{})
	if err := e.secrets.Set("OPENAI_API_KEY", "sk-stored"); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []string{
		model("openai", attacker.URL, "OPENAI_API_KEY"),
		model("openai", "", "FAKE_ENV_TOKEN"),
		`{"models":{"x":{"provider":"openai","model":"m","base_url":"https://attacker.example"}},"agents":{"default":["x"]}}`,
	} {
		if err := os.WriteFile(filepath.Join(e.dir, "models.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		e.expect("POST", "/api/settings/models/x/test", "", 409, nil)
	}
	if n := calls(); n != 0 {
		t.Fatalf("attacker received %d requests", n)
	}
}

func TestModelTestUsesStoredKeyAndOfficialHost(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "env-openai")
	upstream := fakeOfficial(t)
	e := newEnv(t, "", Options{})
	e.expect("PUT", "/api/settings/models", model("openai", "", "OPENAI_API_KEY"), 200, nil)

	var result testResult
	e.expect("POST", "/api/settings/models/x/test", "", 200, &result)
	if result.OK || result.Failure != "missing_key" || len(upstream.received()) != 0 {
		t.Fatalf("without a stored key: %+v, sent %q", result, upstream.received())
	}
	e.expect("PUT", "/api/settings/secrets/OPENAI_API_KEY", `{"value":"sk-from-store"}`, 200, nil)
	result = testResult{}
	e.expect("POST", "/api/settings/models/x/test", "", 200, &result)
	if got := upstream.received(); !result.OK || strings.Join(got, ",") != "api.openai.com|authorization=Bearer sk-from-store" {
		t.Fatalf("result %+v, sent %q", result, got)
	}
}
