package models

import (
	"fmt"
	"strings"
)

// FailureKind classifies why a provider call failed, so the registry can
// decide whether trying the next model makes sense.
type FailureKind string

const (
	FailureTimeout         FailureKind = "timeout"
	FailureNetwork         FailureKind = "network"
	FailureRateLimited     FailureKind = "rate_limited"
	FailureServer          FailureKind = "server_error"
	FailureMissingKey      FailureKind = "missing_key"
	FailureHTTPStatus      FailureKind = "http_status"
	FailureInvalidResponse FailureKind = "invalid_response"
	FailureCanceled        FailureKind = "canceled"
	FailureCooldown        FailureKind = "cooldown"
	FailureUnknown         FailureKind = "unknown"
)

// retryable reports whether a failure of this kind should move on to the next model.
func (k FailureKind) retryable() bool {
	switch k {
	case FailureTimeout, FailureNetwork, FailureRateLimited, FailureServer, FailureMissingKey:
		return true
	}
	return false
}

// ProviderError is returned by the provider adapters. It never carries the
// API key, the prompt or the raw response body.
type ProviderError struct {
	Provider string
	Kind     FailureKind
	Status   int   // HTTP status, when Kind derives from one
	cause    error // only set for context errors, which are safe to expose
}

func (e *ProviderError) Error() string {
	msg := fmt.Sprintf("model provider %s: %s", e.Provider, e.Kind)
	if e.Status != 0 {
		msg += fmt.Sprintf(" (HTTP status %d)", e.Status)
	}
	if e.cause != nil {
		msg += ": " + e.cause.Error()
	}
	return msg
}

func (e *ProviderError) Unwrap() error { return e.cause }

// Attempt records the outcome of one model in a failover chain.
type Attempt struct {
	Name   string // model name from the configuration
	Kind   FailureKind
	Status int
}

// FailoverError is returned when every model configured for an agent failed.
// It lists configuration names and failure kinds only.
type FailoverError struct {
	Agent    string
	Attempts []Attempt
}

func (e *FailoverError) Error() string {
	parts := make([]string, 0, len(e.Attempts))
	for _, a := range e.Attempts {
		p := a.Name + ": " + string(a.Kind)
		if a.Status != 0 {
			p += fmt.Sprintf(" (HTTP status %d)", a.Status)
		}
		parts = append(parts, p)
	}
	return fmt.Sprintf("all models failed for agent %q: %s", e.Agent, strings.Join(parts, "; "))
}
