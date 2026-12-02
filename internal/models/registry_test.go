package models

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer answers like an OpenAI-compatible server with a fixed status and
// counts the requests it receives.
type fakeServer struct {
	*httptest.Server
	status atomic.Int32
	hits   atomic.Int32
	reply  string
}

func newFakeServer(t *testing.T, status int, reply string) *fakeServer {
	t.Helper()
	s := &fakeServer{reply: reply}
	s.status.Store(int32(status))
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		w.WriteHeader(int(s.status.Load()))
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}]}`, s.reply)
	}))
	t.Cleanup(s.Close)
	return s
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func compatModel(url string) ModelConfig {
	return ModelConfig{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: url, KeyEnv: "PIM_TEST_KEY"}
}

func newTestRegistry(t *testing.T, cfg *Config, clock *fakeClock) *Registry {
	t.Helper()
	opts := RegistryOptions{Getenv: testGetenv(map[string]string{"PIM_TEST_KEY": testKey})}
	if clock != nil {
		opts.Now = clock.Now
	}
	r, err := NewRegistry(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRegistryFailoverOnServerError(t *testing.T) {
	first := newFakeServer(t, 500, "first")
	second := newFakeServer(t, 200, "second")
	r := newTestRegistry(t, &Config{
		Models: map[string]ModelConfig{"a": compatModel(first.URL), "b": compatModel(second.URL)},
		Agents: map[string][]string{"verifier": {"a", "b"}, DefaultAgent: {"b"}},
	}, nil)
	got, err := r.For("verifier").Complete(context.Background(), "p")
	if err != nil || got != "second" || first.hits.Load() != 1 || second.hits.Load() != 1 {
		t.Fatalf("Complete() = %q, %v (hits %d/%d)", got, err, first.hits.Load(), second.hits.Load())
	}
}

func TestRegistryUnknownAgentUsesDefault(t *testing.T) {
	a := newFakeServer(t, 200, "a")
	d := newFakeServer(t, 200, "default")
	r := newTestRegistry(t, &Config{
		Models: map[string]ModelConfig{"a": compatModel(a.URL), "d": compatModel(d.URL)},
		Agents: map[string][]string{"verifier": {"a"}, DefaultAgent: {"d"}},
	}, nil)
	if got, err := r.For("collector").Complete(context.Background(), "p"); err != nil || got != "default" {
		t.Fatalf("Complete() = %q, %v", got, err)
	}
	if got, err := r.For("verifier").Complete(context.Background(), "p"); err != nil || got != "a" {
		t.Fatalf("Complete() = %q, %v", got, err)
	}
}

func TestRegistryRateLimitCooldown(t *testing.T) {
	limited := newFakeServer(t, 429, "limited")
	backup := newFakeServer(t, 200, "backup")
	clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	r := newTestRegistry(t, &Config{
		Models:          map[string]ModelConfig{"a": compatModel(limited.URL), "b": compatModel(backup.URL)},
		Agents:          map[string][]string{DefaultAgent: {"a", "b"}},
		CooldownSeconds: 30,
	}, clock)
	m := r.For(DefaultAgent)
	for i := 0; i < 2; i++ {
		if got, err := m.Complete(context.Background(), "p"); err != nil || got != "backup" {
			t.Fatalf("call %d: Complete() = %q, %v", i, got, err)
		}
	}
	if limited.hits.Load() != 1 {
		t.Fatalf("rate-limited model called %d times during cooldown", limited.hits.Load())
	}
	limited.status.Store(200)
	clock.Advance(29 * time.Second)
	if got, _ := m.Complete(context.Background(), "p"); got != "backup" {
		t.Fatalf("model used before cooldown ended: %q", got)
	}
	clock.Advance(time.Second)
	if got, err := m.Complete(context.Background(), "p"); err != nil || got != "limited" {
		t.Fatalf("after cooldown: Complete() = %q, %v", got, err)
	}
}

func TestRegistryCanceledContextDoesNotFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The server only notices a closed connection once the body is consumed.
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	backup := newFakeServer(t, 200, "backup")
	r := newTestRegistry(t, &Config{
		Models: map[string]ModelConfig{"a": compatModel(slow.URL), "b": compatModel(backup.URL)},
		Agents: map[string][]string{DefaultAgent: {"a", "b"}},
	}, nil)
	_, err := r.For(DefaultAgent).Complete(ctx, "p")
	var ferr *FailoverError
	if !errors.Is(err, context.Canceled) || errors.As(err, &ferr) || backup.hits.Load() != 0 {
		t.Fatalf("got %v, backup hits %d", err, backup.hits.Load())
	}
	if _, err := r.For(DefaultAgent).Complete(ctx, "p"); !errors.Is(err, context.Canceled) || backup.hits.Load() != 0 {
		t.Fatalf("already canceled: got %v", err)
	}
}

func TestRegistryNonRetryableErrorStops(t *testing.T) {
	unauthorized := newFakeServer(t, 401, "")
	backup := newFakeServer(t, 200, "backup")
	r := newTestRegistry(t, &Config{
		Models: map[string]ModelConfig{"a": compatModel(unauthorized.URL), "b": compatModel(backup.URL)},
		Agents: map[string][]string{DefaultAgent: {"a", "b"}},
	}, nil)
	_, err := r.For(DefaultAgent).Complete(context.Background(), "p")
	var perr *ProviderError
	if !errors.As(err, &perr) || perr.Status != 401 || backup.hits.Load() != 0 || !strings.Contains(err.Error(), `"a"`) {
		t.Fatalf("got %v, backup hits %d", err, backup.hits.Load())
	}
}

func TestRegistryAllFail(t *testing.T) {
	down := newFakeServer(t, 503, "")
	limited := newFakeServer(t, 429, "")
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	cfg := &Config{
		Models: map[string]ModelConfig{
			"down":    compatModel(down.URL),
			"limited": compatModel(limited.URL),
			"gone":    compatModel(goneURL),
			"nokey":   {Provider: ProviderAnthropic, Model: "m", BaseURL: down.URL, KeyEnv: "PIM_UNSET_KEY"},
		},
		Agents: map[string][]string{DefaultAgent: {"nokey", "down", "limited", "gone"}},
	}
	r := newTestRegistry(t, cfg, nil)
	m := r.For("planner")
	_, err := m.Complete(context.Background(), "SECRET-PROMPT")
	var ferr *FailoverError
	if !errors.As(err, &ferr) || ferr.Agent != "planner" {
		t.Fatalf("got %v", err)
	}
	want := []Attempt{
		{"nokey", FailureMissingKey, 0}, {"down", FailureServer, 503},
		{"limited", FailureRateLimited, 429}, {"gone", FailureNetwork, 0},
	}
	if fmt.Sprint(ferr.Attempts) != fmt.Sprint(want) {
		t.Fatalf("attempts = %v; want %v", ferr.Attempts, want)
	}
	for _, leak := range []string{testKey, "SECRET-PROMPT"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaks %q: %v", leak, err)
		}
	}
	_, err = m.Complete(context.Background(), "p")
	if !errors.As(err, &ferr) || ferr.Attempts[2].Kind != FailureCooldown {
		t.Fatalf("second call: %v", err)
	}
}

func TestRegistryWithFakeModels(t *testing.T) {
	r := newRegistry(map[string]Model{
		"timeout": FakeModel{Err: &ProviderError{Provider: "fake", Kind: FailureTimeout}},
		"other":   FakeModel{Err: errors.New("boom")},
		"ok":      FakeModel{Response: "done"},
	}, map[string][]string{DefaultAgent: {"timeout", "ok"}, "x": {"other", "ok"}}, 0, nil)
	if got, err := r.For(DefaultAgent).Complete(context.Background(), "p"); err != nil || got != "done" {
		t.Fatalf("Complete() = %q, %v", got, err)
	}
	if _, err := r.For("x").Complete(context.Background(), "p"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("unclassified error should stop the chain: %v", err)
	}
}

func TestNewRegistryRejectsInvalidConfig(t *testing.T) {
	if _, err := NewRegistry(&Config{}, RegistryOptions{}); err == nil {
		t.Fatal("accepted empty config")
	}
	if _, err := NewRegistry(nil, RegistryOptions{}); err == nil {
		t.Fatal("accepted nil config")
	}
}

func TestRegistryConcurrent(t *testing.T) {
	flaky := newFakeServer(t, 429, "flaky")
	stable := newFakeServer(t, 200, "stable")
	clock := &fakeClock{t: time.Unix(0, 0)}
	r := newTestRegistry(t, &Config{
		Models: map[string]ModelConfig{"flaky": compatModel(flaky.URL), "stable": compatModel(stable.URL)},
		Agents: map[string][]string{DefaultAgent: {"stable"}, "verifier": {"flaky", "stable"}},
	}, clock)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			agent := []string{"verifier", DefaultAgent, "collector"}[i%3]
			if i%8 == 0 {
				clock.Advance(time.Minute)
			}
			got, err := r.For(agent).Complete(context.Background(), "p")
			if err != nil || got != "stable" {
				errs <- fmt.Errorf("%s: %q, %v", agent, got, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
