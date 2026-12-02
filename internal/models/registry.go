package models

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const defaultCooldown = 60 * time.Second

func secondsDuration(s int) time.Duration { return time.Duration(s) * time.Second }

// RegistryOptions holds injectable dependencies; zero values use the real ones.
type RegistryOptions struct {
	Now    func() time.Time
	Getenv func(string) string
}

// Registry resolves the model chain for each agent and tracks rate-limit
// cooldowns. It is safe for concurrent use.
type Registry struct {
	models   map[string]Model
	agents   map[string][]string
	cooldown time.Duration
	now      func() time.Time

	mu        sync.Mutex
	coolUntil map[string]time.Time
}

// NewRegistry validates cfg and builds one adapter per configured model.
func NewRegistry(cfg *Config, opts RegistryOptions) (*Registry, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("build model registry: %w", err)
	}
	models := make(map[string]Model, len(cfg.Models))
	for name, mc := range cfg.Models {
		m, err := mc.build(opts.Getenv)
		if err != nil {
			return nil, fmt.Errorf("build model registry: model %q: %w", name, err)
		}
		models[name] = m
	}
	agents := make(map[string][]string, len(cfg.Agents))
	for agent, refs := range cfg.Agents {
		agents[agent] = append([]string(nil), refs...)
	}
	return newRegistry(models, agents, secondsDuration(cfg.CooldownSeconds), opts.Now), nil
}

func newRegistry(models map[string]Model, agents map[string][]string, cooldown time.Duration, now func() time.Time) *Registry {
	if cooldown == 0 {
		cooldown = defaultCooldown
	}
	if now == nil {
		now = time.Now
	}
	return &Registry{models: models, agents: agents, cooldown: cooldown, now: now, coolUntil: map[string]time.Time{}}
}

// For returns a Model that tries the agent's models in order, falling back to
// the default list when the agent has no entry of its own.
func (r *Registry) For(agent string) Model {
	chain, ok := r.agents[agent]
	if !ok {
		chain = r.agents[DefaultAgent]
	}
	return &failoverModel{registry: r, agent: agent, chain: chain}
}

func (r *Registry) coolingDown(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.coolUntil[name]
	if !ok {
		return false
	}
	if !r.now().Before(until) {
		delete(r.coolUntil, name)
		return false
	}
	return true
}

func (r *Registry) startCooldown(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.coolUntil[name] = r.now().Add(r.cooldown)
}

type failoverModel struct {
	registry *Registry
	agent    string
	chain    []string
}

func (f *failoverModel) Complete(ctx context.Context, prompt string) (string, error) {
	attempts := make([]Attempt, 0, len(f.chain))
	for _, name := range f.chain {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if f.registry.coolingDown(name) {
			attempts = append(attempts, Attempt{Name: name, Kind: FailureCooldown})
			continue
		}
		out, err := f.registry.models[name].Complete(ctx, prompt)
		if err == nil {
			return out, nil
		}
		var perr *ProviderError
		if !errors.As(err, &perr) {
			if ctx.Err() != nil {
				return "", err
			}
			return "", fmt.Errorf("model %q: %w", name, err)
		}
		if perr.Kind == FailureCanceled {
			return "", err
		}
		if !perr.Kind.retryable() {
			return "", fmt.Errorf("model %q: %w", name, err)
		}
		if perr.Kind == FailureRateLimited {
			f.registry.startCooldown(name)
		}
		attempts = append(attempts, Attempt{Name: name, Kind: perr.Kind, Status: perr.Status})
	}
	return "", &FailoverError{Agent: f.agent, Attempts: attempts}
}

var _ Model = (*failoverModel)(nil)
