package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Miguel7293/PiM/internal/models"
)

const (
	// testTimeoutSeconds bounds one model test; a test answers the settings
	// screen, so it must not take a scan's patience.
	testTimeoutSeconds = 15
	// testPrompt is fixed and carries no user data.
	testPrompt    = "Reply with the single word OK."
	testMaxTokens = 16
)

type modelView struct {
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	BaseURL          string `json:"base_url,omitempty"`
	KeyEnv           string `json:"key_env,omitempty"`
	KeyConfigured    bool   `json:"key_configured"`
	MaxTokens        int    `json:"max_tokens,omitempty"`
	TimeoutSeconds   int    `json:"timeout_seconds,omitempty"`
	MaxResponseBytes int64  `json:"max_response_bytes,omitempty"`
}

// modelsView is the configuration as the settings screen sees it: key
// variable names and whether each holds a value, never the value itself.
type modelsView struct {
	Configured      bool                 `json:"configured"`
	Valid           bool                 `json:"valid"`
	Error           string               `json:"error,omitempty"`
	Models          map[string]modelView `json:"models"`
	Agents          map[string][]string  `json:"agents"`
	CooldownSeconds int                  `json:"cooldown_seconds"`
}

var errNoConfig = errors.New("no model configuration")

// loadModels reads the configuration file; errNoConfig means it is absent.
// Other errors come from models.LoadConfig, which never quotes values.
func (s *Service) loadModels() (*models.Config, error) {
	file, err := os.Open(s.modelsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoConfig
	}
	if err != nil {
		return nil, errors.New("cannot open the model configuration")
	}
	defer file.Close()
	return models.LoadConfig(file)
}

func (s *Service) view(cfg *models.Config) modelsView {
	v := modelsView{Configured: true, Valid: true, Models: map[string]modelView{}, Agents: map[string][]string{}, CooldownSeconds: cfg.CooldownSeconds}
	for name, m := range cfg.Models {
		v.Models[name] = modelView{
			Provider: m.Provider, Model: m.Model, BaseURL: m.BaseURL, KeyEnv: m.KeyEnv,
			KeyConfigured: m.KeyEnv != "" && s.storedKey(m.KeyEnv) != "",
			MaxTokens:     m.MaxTokens, TimeoutSeconds: m.TimeoutSeconds, MaxResponseBytes: m.MaxResponseBytes,
		}
	}
	for agent, chain := range cfg.Agents {
		v.Agents[agent] = append([]string{}, chain...)
	}
	return v
}

func (s *Service) getModels(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadModels()
	switch {
	case errors.Is(err, errNoConfig):
		writeJSON(w, http.StatusOK, modelsView{Models: map[string]modelView{}, Agents: map[string][]string{}})
	case err != nil:
		writeJSON(w, http.StatusOK, modelsView{Configured: true, Error: err.Error(), Models: map[string]modelView{}, Agents: map[string][]string{}})
	default:
		writeJSON(w, http.StatusOK, s.view(cfg))
	}
}

// putModels replaces the configuration. The scan runner reads the file for
// every scan, so the next one uses it. Keys are stored separately, through
// PUT /api/settings/secrets/{NAME}.
func (s *Service) putModels(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		bodyError(w, errBodyTooLarge)
		return
	}
	cfg, err := models.LoadConfig(bytes.NewReader(data))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := checkEndpoints(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode model configuration")
		return
	}
	s.modelsMu.Lock()
	err = writeAtomic(s.modelsPath, append(out, '\n'))
	s.modelsMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot save the model configuration")
		return
	}
	writeJSON(w, http.StatusOK, s.view(cfg))
}

type testResult struct {
	OK      bool   `json:"ok"`
	Failure string `json:"failure,omitempty"`
	Status  int    `json:"status,omitempty"`
}

// testModel sends a fixed, trivial prompt to one configured model. The
// answer is discarded: only whether the call worked is reported.
func (s *Service) testModel(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfg, err := s.loadModels()
	if errors.Is(err, errNoConfig) {
		writeError(w, http.StatusNotFound, "no model configuration")
		return
	}
	if err != nil {
		writeError(w, http.StatusConflict, "the saved model configuration is invalid")
		return
	}
	mc, ok := cfg.Models[name]
	if !ok {
		writeError(w, http.StatusNotFound, "model not found")
		return
	}
	// A hand-edited configuration may point anywhere; the API only sends
	// test traffic where it would accept the configuration itself.
	if err := checkEndpoint(mc); err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("the settings screen cannot test this model: %v", err))
		return
	}
	key := mc.KeyEnv
	getenv := func(name string) string {
		if key == "" || name != key {
			return ""
		}
		return s.storedKey(name)
	}
	if mc.TimeoutSeconds == 0 || mc.TimeoutSeconds > testTimeoutSeconds {
		mc.TimeoutSeconds = testTimeoutSeconds
	}
	mc.MaxTokens = testMaxTokens
	single := &models.Config{Models: map[string]models.ModelConfig{name: mc}, Agents: map[string][]string{models.DefaultAgent: {name}}}
	registry, err := models.NewRegistry(single, models.RegistryOptions{Getenv: getenv})
	if err != nil {
		writeError(w, http.StatusConflict, "the saved model configuration is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), (testTimeoutSeconds+1)*time.Second)
	defer cancel()
	_, err = registry.For(models.DefaultAgent).Complete(ctx, testPrompt)
	writeJSON(w, http.StatusOK, classify(ctx, err))
}

func classify(ctx context.Context, err error) testResult {
	if err == nil {
		return testResult{OK: true}
	}
	var failover *models.FailoverError
	if errors.As(err, &failover) && len(failover.Attempts) > 0 {
		last := failover.Attempts[len(failover.Attempts)-1]
		return testResult{Failure: string(last.Kind), Status: last.Status}
	}
	var perr *models.ProviderError
	if errors.As(err, &perr) {
		return testResult{Failure: string(perr.Kind), Status: perr.Status}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return testResult{Failure: string(models.FailureTimeout)}
	}
	if ctx.Err() != nil {
		return testResult{Failure: string(models.FailureCanceled)}
	}
	return testResult{Failure: string(models.FailureUnknown)}
}

// writeAtomic replaces path through a temporary file in the same directory,
// so a reader never sees a partial configuration.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create configuration directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary configuration: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op once renamed
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write temporary configuration: %w", err)
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("replace configuration: %w", err)
	}
	return nil
}
