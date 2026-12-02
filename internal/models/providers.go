package models

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	ProviderAnthropic        = "anthropic"
	ProviderOpenAICompatible = "openai"
	ProviderOllama           = "ollama"

	defaultProviderTimeout  = 60 * time.Second
	defaultMaxResponseBytes = 4 << 20
	defaultMaxTokens        = 4096
	anthropicVersion        = "2023-06-01"
)

var defaultBaseURLs = map[string]string{
	ProviderAnthropic:        "https://api.anthropic.com",
	ProviderOpenAICompatible: "https://api.openai.com",
	ProviderOllama:           "http://localhost:11434",
}

// ProviderOptions configures a provider adapter. The key is never stored:
// only the name of the environment variable that holds it.
type ProviderOptions struct {
	BaseURL          string // empty selects the provider's default
	Model            string
	KeyEnv           string
	MaxTokens        int           // Anthropic only; 0 selects a default
	Timeout          time.Duration // 0 selects a default
	MaxResponseBytes int64         // 0 selects a default
	// Getenv reads the key; nil means os.Getenv. Injectable for tests.
	Getenv func(string) string
}

// ProviderModel is a Model backed by a provider's HTTP API.
type ProviderModel struct {
	provider   string
	endpoint   string
	model      string
	keyEnv     string
	maxTokens  int
	timeout    time.Duration
	maxBytes   int64
	getenv     func(string) string
	client     *http.Client
	requireKey bool
}

// NewAnthropic returns an adapter for the Anthropic Messages API.
func NewAnthropic(opts ProviderOptions) (*ProviderModel, error) {
	return newProviderModel(ProviderAnthropic, "/v1/messages", opts)
}

// NewOpenAICompatible returns an adapter for OpenAI and servers exposing the
// same chat completions API. An empty KeyEnv allows unauthenticated servers.
func NewOpenAICompatible(opts ProviderOptions) (*ProviderModel, error) {
	return newProviderModel(ProviderOpenAICompatible, "/v1/chat/completions", opts)
}

// NewOllama returns an adapter for a local Ollama server. It never sends a key.
func NewOllama(opts ProviderOptions) (*ProviderModel, error) {
	if opts.KeyEnv != "" {
		return nil, fmt.Errorf("configure %s model: provider does not use an API key", ProviderOllama)
	}
	return newProviderModel(ProviderOllama, "/api/chat", opts)
}

func newProviderModel(provider, path string, opts ProviderOptions) (*ProviderModel, error) {
	if strings.TrimSpace(opts.Model) == "" {
		return nil, fmt.Errorf("configure %s model: model is empty", provider)
	}
	if provider == ProviderAnthropic && opts.KeyEnv == "" {
		return nil, fmt.Errorf("configure %s model: key environment variable name is required", provider)
	}
	if opts.KeyEnv != "" && !validEnvName(opts.KeyEnv) {
		// Do not echo the value: a key pasted here by mistake must not leak.
		return nil, fmt.Errorf("configure %s model: invalid key environment variable name", provider)
	}
	base := opts.BaseURL
	if base == "" {
		base = defaultBaseURLs[provider]
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("configure %s model: invalid base URL", provider)
	}
	if opts.MaxTokens < 0 || opts.Timeout < 0 || opts.MaxResponseBytes < 0 {
		return nil, fmt.Errorf("configure %s model: negative limit", provider)
	}
	m := &ProviderModel{
		provider:   provider,
		endpoint:   strings.TrimRight(base, "/") + path,
		model:      opts.Model,
		keyEnv:     opts.KeyEnv,
		maxTokens:  opts.MaxTokens,
		timeout:    opts.Timeout,
		maxBytes:   opts.MaxResponseBytes,
		getenv:     opts.Getenv,
		requireKey: opts.KeyEnv != "",
		client: &http.Client{
			// Credentials and prompts must stay at the configured endpoint.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if m.maxTokens == 0 {
		m.maxTokens = defaultMaxTokens
	}
	if m.timeout == 0 {
		m.timeout = defaultProviderTimeout
	}
	if m.maxBytes == 0 {
		m.maxBytes = defaultMaxResponseBytes
	}
	if m.getenv == nil {
		m.getenv = os.Getenv
	}
	return m, nil
}

func validEnvName(s string) bool {
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (m *ProviderModel) fail(kind FailureKind, status int) error {
	return &ProviderError{Provider: m.provider, Kind: kind, Status: status}
}

// Complete sends the prompt as a single user message.
func (m *ProviderModel) Complete(ctx context.Context, prompt string) (string, error) {
	if m == nil || m.client == nil {
		return "", fmt.Errorf("complete model: unconfigured model")
	}
	if err := ctx.Err(); err != nil {
		return "", &ProviderError{Provider: m.provider, Kind: FailureCanceled, cause: err}
	}
	key := ""
	if m.requireKey {
		if key = m.getenv(m.keyEnv); key == "" {
			return "", m.fail(FailureMissingKey, 0)
		}
	}

	messages := []chatMessage{{Role: "user", Content: prompt}}
	var payload any
	switch m.provider {
	case ProviderAnthropic:
		payload = struct {
			Model     string        `json:"model"`
			MaxTokens int           `json:"max_tokens"`
			Messages  []chatMessage `json:"messages"`
		}{m.model, m.maxTokens, messages}
	case ProviderOpenAICompatible:
		payload = struct {
			Model    string        `json:"model"`
			Messages []chatMessage `json:"messages"`
		}{m.model, messages}
	case ProviderOllama:
		payload = struct {
			Model    string        `json:"model"`
			Messages []chatMessage `json:"messages"`
			Stream   bool          `json:"stream"`
		}{m.model, messages, false}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("complete %s model: encode request: %w", m.provider, err)
	}

	callCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, m.endpoint, bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("complete %s model: cannot create request", m.provider)
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case m.provider == ProviderAnthropic:
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", anthropicVersion)
	case key != "":
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return "", m.transportError(ctx, callCtx, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return "", m.fail(FailureRateLimited, resp.StatusCode)
	case resp.StatusCode >= 500:
		return "", m.fail(FailureServer, resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return "", m.fail(FailureHTTPStatus, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, m.maxBytes+1))
	if err != nil {
		return "", m.transportError(ctx, callCtx, err)
	}
	if int64(len(body)) > m.maxBytes {
		return "", m.fail(FailureInvalidResponse, 0)
	}
	text, ok := m.decode(body)
	if !ok {
		return "", m.fail(FailureInvalidResponse, 0)
	}
	return text, nil
}

// transportError classifies a failed request without exposing the underlying
// error, whose text may include endpoint details.
func (m *ProviderModel) transportError(parent, call context.Context, err error) error {
	if perr := parent.Err(); perr != nil {
		return &ProviderError{Provider: m.provider, Kind: FailureCanceled, cause: perr}
	}
	var netErr net.Error
	if errors.Is(call.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return m.fail(FailureTimeout, 0)
	}
	return m.fail(FailureNetwork, 0)
}

func (m *ProviderModel) decode(body []byte) (string, bool) {
	switch m.provider {
	case ProviderAnthropic:
		var r struct {
			Content []struct {
				Type string  `json:"type"`
				Text *string `json:"text"`
			} `json:"content"`
		}
		if json.Unmarshal(body, &r) != nil {
			return "", false
		}
		var sb strings.Builder
		found := false
		for _, c := range r.Content {
			if c.Type == "text" && c.Text != nil {
				sb.WriteString(*c.Text)
				found = true
			}
		}
		return sb.String(), found
	case ProviderOpenAICompatible:
		var r struct {
			Choices []struct {
				Message struct {
					Content *string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal(body, &r) != nil || len(r.Choices) == 0 || r.Choices[0].Message.Content == nil {
			return "", false
		}
		return *r.Choices[0].Message.Content, true
	case ProviderOllama:
		var r struct {
			Message *struct {
				Content *string `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(body, &r) != nil || r.Message == nil || r.Message.Content == nil {
			return "", false
		}
		return *r.Message.Content, true
	}
	return "", false
}

var _ Model = (*ProviderModel)(nil)
