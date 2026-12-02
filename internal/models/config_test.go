package models

import (
	"strings"
	"testing"
)

const validConfigJSON = `{
  "models": {
    "strong": {"provider": "anthropic", "model": "cloud-model", "key_env": "ANTHROPIC_API_KEY", "max_tokens": 2048},
    "compat": {"provider": "openai", "model": "compat-model", "base_url": "http://127.0.0.1:8000"},
    "local":  {"provider": "ollama", "model": "local-model", "base_url": "http://localhost:11434", "timeout_seconds": 120}
  },
  "agents": {
    "verifier": ["strong", "local"],
    "default":  ["local"]
  },
  "cooldown_seconds": 30
}`

func TestLoadConfig(t *testing.T) {
	cfg, err := LoadConfig(strings.NewReader(validConfigJSON))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Models["strong"].KeyEnv != "ANTHROPIC_API_KEY" || cfg.Models["local"].TimeoutSeconds != 120 ||
		len(cfg.Agents["verifier"]) != 2 || cfg.CooldownSeconds != 30 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadConfigRejects(t *testing.T) {
	for _, tc := range []struct {
		name, json, wantErr string
	}{
		{"unknown provider", `{"models":{"a":{"provider":"acme","model":"m"}},"agents":{"default":["a"]}}`, "unknown provider"},
		{"missing reference", `{"models":{"a":{"provider":"ollama","model":"m"}},"agents":{"default":["a"],"verifier":["b"]}}`, `unknown model "b"`},
		{"literal api_key", `{"models":{"a":{"provider":"openai","model":"m","api_key":"sk-SECRET"}},"agents":{"default":["a"]}}`, "literal secret"},
		{"literal key", `{"models":{"a":{"provider":"openai","model":"m","key":"sk-SECRET"}},"agents":{"default":["a"]}}`, "literal secret"},
		{"top-level token", `{"token":"sk-SECRET","models":{"a":{"provider":"ollama","model":"m"}},"agents":{"default":["a"]}}`, "literal secret"},
		{"key in key_env", `{"models":{"a":{"provider":"openai","model":"m","key_env":"sk-SECRET"}},"agents":{"default":["a"]}}`, "environment variable name"},
		{"missing default", `{"models":{"a":{"provider":"ollama","model":"m"}},"agents":{"verifier":["a"]}}`, `"default" list is required`},
		{"empty model", `{"models":{"a":{"provider":"ollama","model":""}},"agents":{"default":["a"]}}`, "model is empty"},
		{"empty agent list", `{"models":{"a":{"provider":"ollama","model":"m"}},"agents":{"default":[]}}`, "empty model list"},
		{"no models", `{"models":{},"agents":{"default":["a"]}}`, "no models"},
		{"unknown field", `{"models":{"a":{"provider":"ollama","model":"m","temp":1}},"agents":{"default":["a"]}}`, "schema"},
		{"invalid JSON", `{"models":`, "invalid JSON"},
		{"trailing data", `{"models":{"a":{"provider":"ollama","model":"m"}},"agents":{"default":["a"]}} {}`, "invalid JSON"},
		{"negative cooldown", `{"models":{"a":{"provider":"ollama","model":"m"}},"agents":{"default":["a"]},"cooldown_seconds":-1}`, "cooldown"},
		{"bad base url", `{"models":{"a":{"provider":"ollama","model":"m","base_url":"file:///x"}},"agents":{"default":["a"]}}`, "base URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(strings.NewReader(tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadConfig() error = %v; want %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "sk-SECRET") {
				t.Fatalf("error leaks key: %v", err)
			}
		})
	}
}

func TestLoadConfigSizeLimit(t *testing.T) {
	if _, err := LoadConfig(strings.NewReader(strings.Repeat(" ", maxConfigBytes+1))); err == nil {
		t.Fatal("accepted oversized config")
	}
}
