package intent

import (
	"context"
	"encoding/json"
)

type ValidationRequest struct {
	UserID         string          `json:"user_id"`
	AgentID        string          `json:"agent_id"`
	SessionID      string          `json:"session_id"`
	ToolName       string          `json:"tool_name"`
	ReasoningTrace string          `json:"reasoning_trace"`
	Arguments      json.RawMessage `json:"arguments"`
}

type ValidationResult struct {
	Allowed bool    `json:"allowed"`
	Score   float64 `json:"score,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

type Validator interface {
	Validate(ctx context.Context, req ValidationRequest) (ValidationResult, error)
}

type NoopValidator struct{}

func (NoopValidator) Validate(_ context.Context, _ ValidationRequest) (ValidationResult, error) {
	return ValidationResult{Allowed: true, Reason: "intent validation disabled"}, nil
}

