package settings

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/scanrun"
)

// The settings API only accepts configurations whose data cannot leave for a
// host the caller picks: whoever holds the API token must not be able to send
// a key, or the findings a scan summarizes, to a server of their own. A
// model with a key always uses its provider's official endpoint, and a
// custom base_url is limited to loopback (a local Ollama, for instance).
// A models.json edited by hand is trusted and not held to these rules.

// providerKeys is the only key each provider may use.
var providerKeys = map[string]string{
	models.ProviderAnthropic:        "ANTHROPIC_API_KEY",
	models.ProviderOpenAICompatible: "OPENAI_API_KEY",
}

var loopbackHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}

// checkEndpoints applies those rules to every model.
func checkEndpoints(cfg *models.Config) error {
	for _, name := range slices.Sorted(maps.Keys(cfg.Models)) {
		if err := checkEndpoint(cfg.Models[name]); err != nil {
			return fmt.Errorf("model %q: %w", name, err)
		}
	}
	return nil
}

func checkEndpoint(m models.ModelConfig) error {
	if m.KeyEnv != "" {
		if !scanrun.IsEnvKeyName(m.KeyEnv) || providerKeys[m.Provider] != m.KeyEnv {
			return errors.New("key_env must be ANTHROPIC_API_KEY for anthropic or OPENAI_API_KEY for openai")
		}
		if m.BaseURL != "" {
			return errors.New("a model with key_env must use the provider's official endpoint; remove base_url")
		}
		return nil
	}
	if m.BaseURL == "" {
		return nil
	}
	u, err := url.Parse(m.BaseURL)
	if err != nil || !loopbackHosts[strings.ToLower(u.Hostname())] {
		return errors.New("base_url must point to 127.0.0.1, localhost or ::1")
	}
	return nil
}

// storedKey reads only the encrypted store: never the process environment,
// which the API must not be able to probe or send anywhere.
func (s *Service) storedKey(name string) string {
	value, ok, err := s.secrets.Get(name)
	if !ok || err != nil {
		return ""
	}
	return value
}
