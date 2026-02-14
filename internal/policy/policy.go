package policy

import "context"

type AccessRequest struct {
	UserID    string
	AgentID   string
	SessionID string
	Action    string
	Resource  string
}

type Decision struct {
	Allowed bool
	Reason  string
}

type Engine interface {
	Authorize(ctx context.Context, req AccessRequest) (Decision, error)
}

