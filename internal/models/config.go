package models

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// DefaultAgent names the model list used by agents without their own entry.
const DefaultAgent = "default"

// Config selects the models available and which ones each agent uses, in
// failover order. Keys are referenced by environment variable name only.
type Config struct {
	Models          map[string]ModelConfig `json:"models"`
	Agents          map[string][]string    `json:"agents"`
	CooldownSeconds int                    `json:"cooldown_seconds,omitempty"`
}

// ModelConfig describes one configured model.
type ModelConfig struct {
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	BaseURL          string `json:"base_url,omitempty"`
	KeyEnv           string `json:"key_env,omitempty"`
	MaxTokens        int    `json:"max_tokens,omitempty"`
	TimeoutSeconds   int    `json:"timeout_seconds,omitempty"`
	MaxResponseBytes int64  `json:"max_response_bytes,omitempty"`
}

const maxConfigBytes = 1 << 20

// LoadConfig decodes and validates a JSON configuration. Unknown fields are
// rejected, and fields that look like a literal secret get a specific error.
func LoadConfig(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("load model config: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("load model config: config exceeds size limit")
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, errors.New("load model config: invalid JSON")
	}
	if field, ok := findSecretField(raw); ok {
		return nil, fmt.Errorf("load model config: field %q looks like a literal secret; use key_env with an environment variable name", field)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		// Decoder errors may quote values; report only the category.
		return nil, errors.New("load model config: config does not match schema")
	}
	if dec.More() {
		return nil, errors.New("load model config: trailing data after config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("load model config: %w", err)
	}
	return &cfg, nil
}

var secretFieldNames = map[string]bool{
	"key": true, "apikey": true, "token": true, "accesstoken": true, "authtoken": true,
	"secret": true, "clientsecret": true, "password": true, "authorization": true, "bearer": true,
}

func findSecretField(v any) (string, bool) {
	switch v := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
			if secretFieldNames[norm] {
				return name, true
			}
			if field, ok := findSecretField(v[name]); ok {
				return field, true
			}
		}
	case []any:
		for _, item := range v {
			if field, ok := findSecretField(item); ok {
				return field, true
			}
		}
	}
	return "", false
}

// Validate checks providers, model fields and agent references.
func (c *Config) Validate() error {
	if c == nil || len(c.Models) == 0 {
		return errors.New("no models configured")
	}
	if c.CooldownSeconds < 0 {
		return errors.New("cooldown_seconds is negative")
	}
	for name, m := range sortedModels(c.Models) {
		if strings.TrimSpace(name) == "" {
			return errors.New("model with empty name")
		}
		if _, err := m.build(nil); err != nil {
			return fmt.Errorf("model %q: %w", name, err)
		}
	}
	if _, ok := c.Agents[DefaultAgent]; !ok {
		return fmt.Errorf("agents: %q list is required", DefaultAgent)
	}
	agents := make([]string, 0, len(c.Agents))
	for agent := range c.Agents {
		agents = append(agents, agent)
	}
	sort.Strings(agents)
	for _, agent := range agents {
		refs := c.Agents[agent]
		if len(refs) == 0 {
			return fmt.Errorf("agent %q: empty model list", agent)
		}
		for _, ref := range refs {
			if _, ok := c.Models[ref]; !ok {
				return fmt.Errorf("agent %q: unknown model %q", agent, ref)
			}
		}
	}
	return nil
}

// sortedModels iterates deterministically so validation errors are stable.
func sortedModels(m map[string]ModelConfig) func(func(string, ModelConfig) bool) {
	return func(yield func(string, ModelConfig) bool) {
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if !yield(name, m[name]) {
				return
			}
		}
	}
}

func (m ModelConfig) build(getenv func(string) string) (*ProviderModel, error) {
	if m.TimeoutSeconds < 0 {
		return nil, errors.New("timeout_seconds is negative")
	}
	opts := ProviderOptions{
		BaseURL:          m.BaseURL,
		Model:            m.Model,
		KeyEnv:           m.KeyEnv,
		MaxTokens:        m.MaxTokens,
		Timeout:          secondsDuration(m.TimeoutSeconds),
		MaxResponseBytes: m.MaxResponseBytes,
		Getenv:           getenv,
	}
	switch m.Provider {
	case ProviderAnthropic:
		return NewAnthropic(opts)
	case ProviderOpenAICompatible:
		return NewOpenAICompatible(opts)
	case ProviderOllama:
		return NewOllama(opts)
	}
	return nil, fmt.Errorf("unknown provider %q", m.Provider)
}
