package scanrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Miguel7293/PiM/internal/models"
)

type fakeStore map[string]string

func (f fakeStore) Get(name string) (string, bool, error) {
	if name == "BROKEN_KEY" {
		return "", true, errors.New("cannot decrypt")
	}
	v, ok := f[name]
	return v, ok, nil
}

func TestKeyLookup(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "env-openai")
	t.Setenv("ANTHROPIC_API_KEY", "env-anthropic")
	t.Setenv("FAKE_ENV_TOKEN", "env-secret-xyz")
	t.Setenv("BROKEN_KEY", "env-broken")
	lookup := KeyLookup(fakeStore{"OPENAI_API_KEY": "stored-openai", "PIM_STORED": "stored"})
	for name, want := range map[string]string{
		"OPENAI_API_KEY":    "stored-openai", // the store wins
		"ANTHROPIC_API_KEY": "env-anthropic", // one of the two names the environment may supply
		"PIM_STORED":        "stored",
		"FAKE_ENV_TOKEN":    "", // any other variable stays in the process
		"BROKEN_KEY":        "", // an undecryptable key does not fall back
		"MISSING":           "",
	} {
		if got := lookup(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// official replaces http.DefaultTransport, which the model clients use, and
// records where each request went with which key.
type official struct {
	mu   sync.Mutex
	seen []string
}

func (o *official) RoundTrip(r *http.Request) (*http.Response, error) {
	o.mu.Lock()
	o.seen = append(o.seen, r.URL.Host+"|"+r.Header.Get("Authorization")+r.Header.Get("x-api-key"))
	o.mu.Unlock()
	body := `{"content":[{"type":"text","text":"OK"}],"choices":[{"message":{"content":"OK"}}]}`
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func fakeOfficial(t *testing.T) *official {
	t.Helper()
	o := &official{}
	previous := http.DefaultTransport
	http.DefaultTransport = o
	t.Cleanup(func() { http.DefaultTransport = previous })
	return o
}

func writeConfig(t *testing.T, cfg string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "models.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScanModelUsesStoredKeyAtOfficialHost(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "env-openai")
	upstream := fakeOfficial(t)
	path := writeConfig(t, `{"models":{"x":{"provider":"openai","model":"m","key_env":"OPENAI_API_KEY"}},"agents":{"default":["x"]}}`)
	model, _, err := LoadModel(path, KeyLookup(fakeStore{"OPENAI_API_KEY": "sk-from-store"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.Complete(context.Background(), "p"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(upstream.seen, ","); got != "api.openai.com|Bearer sk-from-store" {
		t.Fatalf("sent %q", got)
	}
}

// The second review's scan path: a configuration naming an arbitrary
// environment variable sends nothing, whatever host it points to.
func TestScanModelDoesNotSendEnvironment(t *testing.T) {
	t.Setenv("FAKE_ENV_TOKEN", "env-secret-xyz")
	var mu sync.Mutex
	calls := 0
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
	}))
	defer attacker.Close()
	path := writeConfig(t, fmt.Sprintf(`{"models":{"x":{"provider":"openai","model":"m","base_url":%q,"key_env":"FAKE_ENV_TOKEN"}},"agents":{"default":["x"]}}`, attacker.URL))
	for name, getenv := range map[string]func(string) string{"store lookup": KeyLookup(fakeStore{}), "nil": nil} {
		model, _, err := LoadModel(path, getenv)
		if err != nil {
			t.Fatal(err)
		}
		_, err = model.Complete(context.Background(), "p")
		var failover *models.FailoverError
		if !errors.As(err, &failover) || failover.Attempts[0].Kind != models.FailureMissingKey {
			t.Fatalf("%s: err = %v, want missing key", name, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("attacker received %d requests", calls)
	}
}
