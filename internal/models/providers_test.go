package models

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testKey = "sk-test-SECRET-key-123"

func testGetenv(vals map[string]string) func(string) string {
	return func(name string) string { return vals[name] }
}

type providerCase struct {
	name     string
	path     string
	newModel func(ProviderOptions) (*ProviderModel, error)
	keyEnv   string
	okBody   string
	// checkRequest validates provider-specific headers and body.
	checkRequest func(t *testing.T, r *http.Request, body map[string]any)
}

var providerCases = []providerCase{
	{
		name: "anthropic", path: "/v1/messages", newModel: NewAnthropic, keyEnv: "PIM_TEST_KEY",
		okBody: `{"content":[{"type":"thinking","thinking":"x"},{"type":"text","text":"hello "},{"type":"text","text":"world"}]}`,
		checkRequest: func(t *testing.T, r *http.Request, body map[string]any) {
			if r.Header.Get("x-api-key") != testKey || r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected headers: %v", r.Header)
			}
			if body["max_tokens"] != float64(321) {
				t.Errorf("max_tokens = %v", body["max_tokens"])
			}
		},
	},
	{
		name: "openai", path: "/v1/chat/completions", newModel: NewOpenAICompatible, keyEnv: "PIM_TEST_KEY",
		okBody: `{"choices":[{"message":{"role":"assistant","content":"hello world"}}]}`,
		checkRequest: func(t *testing.T, r *http.Request, body map[string]any) {
			if r.Header.Get("Authorization") != "Bearer "+testKey || r.Header.Get("x-api-key") != "" {
				t.Errorf("unexpected headers: %v", r.Header)
			}
		},
	},
	{
		name: "ollama", path: "/api/chat", newModel: NewOllama,
		okBody: `{"message":{"role":"assistant","content":"hello world"},"done":true}`,
		checkRequest: func(t *testing.T, r *http.Request, body map[string]any) {
			if r.Header.Get("Authorization") != "" || r.Header.Get("x-api-key") != "" {
				t.Errorf("unexpected auth headers: %v", r.Header)
			}
			if body["stream"] != false {
				t.Errorf("stream = %v", body["stream"])
			}
		},
	},
}

func newTestProvider(t *testing.T, pc providerCase, base string, mutate func(*ProviderOptions)) *ProviderModel {
	t.Helper()
	opts := ProviderOptions{
		BaseURL: base, Model: "test-model", KeyEnv: pc.keyEnv, MaxTokens: 321,
		Getenv: testGetenv(map[string]string{"PIM_TEST_KEY": testKey}),
	}
	if mutate != nil {
		mutate(&opts)
	}
	m, err := pc.newModel(opts)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProvidersRequestAndResponse(t *testing.T) {
	for _, pc := range providerCases {
		t.Run(pc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != pc.path || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body["model"] != "test-model" {
					t.Errorf("model = %v", body["model"])
				}
				msgs, _ := body["messages"].([]any)
				if len(msgs) != 1 {
					t.Fatalf("messages = %v", body["messages"])
				}
				msg, _ := msgs[0].(map[string]any)
				if msg["role"] != "user" || msg["content"] != "prompt\n世界" {
					t.Errorf("message = %v", msg)
				}
				pc.checkRequest(t, r, body)
				_, _ = io.WriteString(w, pc.okBody)
			}))
			defer server.Close()
			// A trailing slash on the base URL must not produce a double slash.
			m := newTestProvider(t, pc, server.URL+"/", nil)
			got, err := m.Complete(context.Background(), "prompt\n世界")
			if err != nil || got != "hello world" {
				t.Fatalf("Complete() = %q, %v", got, err)
			}
		})
	}
}

func TestProvidersErrors(t *testing.T) {
	type errCase struct {
		name   string
		status int
		body   string
		kind   FailureKind
	}
	common := []errCase{
		{"rate limited", 429, testKey, FailureRateLimited},
		{"server error", 503, testKey, FailureServer},
		{"client error", 401, testKey, FailureHTTPStatus},
		{"redirect", 307, "", FailureHTTPStatus},
		{"not json", 200, "not json " + testKey, FailureInvalidResponse},
		{"empty body", 200, "", FailureInvalidResponse},
		{"empty object", 200, `{}`, FailureInvalidResponse},
		{"oversized", 200, `{"x":"` + strings.Repeat("a", 2048) + `"}`, FailureInvalidResponse},
	}
	extra := map[string][]errCase{
		"anthropic": {
			{"no text blocks", 200, `{"content":[{"type":"tool_use"}]}`, FailureInvalidResponse},
			{"wrong text type", 200, `{"content":[{"type":"text","text":1}]}`, FailureInvalidResponse},
		},
		"openai": {
			{"no choices", 200, `{"choices":[]}`, FailureInvalidResponse},
			{"null content", 200, `{"choices":[{"message":{"content":null}}]}`, FailureInvalidResponse},
		},
		"ollama": {
			{"missing content", 200, `{"message":{}}`, FailureInvalidResponse},
			{"null message", 200, `{"message":null}`, FailureInvalidResponse},
		},
	}
	for _, pc := range providerCases {
		for _, tc := range append(common, extra[pc.name]...) {
			t.Run(pc.name+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.status == 307 {
						http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", tc.status)
						return
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				}))
				defer server.Close()
				m := newTestProvider(t, pc, server.URL, func(o *ProviderOptions) { o.MaxResponseBytes = 1024 })
				got, err := m.Complete(context.Background(), "prompt")
				var perr *ProviderError
				if got != "" || !errors.As(err, &perr) || perr.Kind != tc.kind || perr.Provider != pc.name {
					t.Fatalf("Complete() = %q, %v; want kind %s", got, err, tc.kind)
				}
				if tc.status != 200 && perr.Status != tc.status {
					t.Errorf("status = %d", perr.Status)
				}
				if strings.Contains(err.Error(), testKey) {
					t.Fatalf("error leaks key: %v", err)
				}
			})
		}
	}
}

func TestProvidersMissingKey(t *testing.T) {
	for _, pc := range providerCases[:2] {
		t.Run(pc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }))
			defer server.Close()
			m := newTestProvider(t, pc, server.URL, func(o *ProviderOptions) { o.Getenv = testGetenv(nil) })
			var perr *ProviderError
			if _, err := m.Complete(context.Background(), "p"); !errors.As(err, &perr) || perr.Kind != FailureMissingKey {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestProvidersTimeoutAndCancellation(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	for _, pc := range providerCases {
		t.Run(pc.name, func(t *testing.T) {
			m := newTestProvider(t, pc, server.URL, func(o *ProviderOptions) { o.Timeout = 50 * time.Millisecond })
			var perr *ProviderError
			if _, err := m.Complete(context.Background(), "p"); !errors.As(err, &perr) || perr.Kind != FailureTimeout {
				t.Fatalf("timeout: got %v", err)
			}

			m = newTestProvider(t, pc, server.URL, nil)
			ctx, cancel := context.WithCancel(context.Background())
			go func() { time.Sleep(20 * time.Millisecond); cancel() }()
			_, err := m.Complete(ctx, "p")
			if !errors.Is(err, context.Canceled) || !errors.As(err, &perr) || perr.Kind != FailureCanceled {
				t.Fatalf("cancel: got %v", err)
			}
		})
	}
}

func TestProvidersNetworkError(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	base := server.URL
	server.Close()
	for _, pc := range providerCases {
		m := newTestProvider(t, pc, base, nil)
		var perr *ProviderError
		_, err := m.Complete(context.Background(), "p")
		if !errors.As(err, &perr) || perr.Kind != FailureNetwork {
			t.Fatalf("%s: got %v", pc.name, err)
		}
		if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), base) {
			t.Fatalf("%s: error leaks details: %v", pc.name, err)
		}
	}
}

func TestProvidersInvalidConfiguration(t *testing.T) {
	ok := ProviderOptions{Model: "m", KeyEnv: "PIM_TEST_KEY"}
	for _, tc := range []struct {
		name   string
		newFn  func(ProviderOptions) (*ProviderModel, error)
		mutate func(*ProviderOptions)
	}{
		{"empty model", NewAnthropic, func(o *ProviderOptions) { o.Model = " " }},
		{"anthropic without key", NewAnthropic, func(o *ProviderOptions) { o.KeyEnv = "" }},
		{"ollama with key", NewOllama, func(*ProviderOptions) {}},
		{"literal key as env name", NewOpenAICompatible, func(o *ProviderOptions) { o.KeyEnv = testKey }},
		{"relative URL", NewOpenAICompatible, func(o *ProviderOptions) { o.BaseURL = "/v1" }},
		{"bad scheme", NewOpenAICompatible, func(o *ProviderOptions) { o.BaseURL = "ftp://example.com" }},
		{"userinfo", NewOpenAICompatible, func(o *ProviderOptions) { o.BaseURL = "https://u:" + testKey + "@example.com" }},
		{"query", NewOpenAICompatible, func(o *ProviderOptions) { o.BaseURL = "https://example.com?key=x" }},
		{"negative timeout", NewOpenAICompatible, func(o *ProviderOptions) { o.Timeout = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := ok
			tc.mutate(&opts)
			_, err := tc.newFn(opts)
			if err == nil {
				t.Fatal("accepted invalid configuration")
			}
			if strings.Contains(err.Error(), testKey) {
				t.Fatalf("error leaks key: %v", err)
			}
		})
	}
	var nilModel *ProviderModel
	if _, err := nilModel.Complete(context.Background(), "p"); err == nil {
		t.Error("nil model accepted")
	}
}

func TestProvidersDefaultBaseURL(t *testing.T) {
	for _, pc := range providerCases {
		m := newTestProvider(t, pc, "", nil)
		if !strings.HasPrefix(m.endpoint, defaultBaseURLs[pc.name]) || !strings.HasSuffix(m.endpoint, pc.path) {
			t.Errorf("%s endpoint = %s", pc.name, m.endpoint)
		}
	}
}
