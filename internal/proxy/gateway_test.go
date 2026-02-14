package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sentinel/internal/intent"
	"sentinel/internal/mcp"
	"sentinel/internal/policy"
	"sentinel/internal/scrubber"
)

type policyStub struct {
	fn func(req policy.AccessRequest) policy.Decision
}

func (p policyStub) Authorize(_ context.Context, req policy.AccessRequest) (policy.Decision, error) {
	return p.fn(req), nil
}

type intentStub struct {
	result intent.ValidationResult
	err    error
}

func (i intentStub) Validate(_ context.Context, _ intent.ValidationRequest) (intent.ValidationResult, error) {
	return i.result, i.err
}

type upstreamStub struct {
	response []byte
	calls    int
}

func (u *upstreamStub) Call(_ context.Context, _ []byte, _ http.Header) ([]byte, int, error) {
	u.calls++
	return u.response, http.StatusOK, nil
}

func TestListToolsFiltersUnauthorizedTools(t *testing.T) {
	upstreamResponse := mcp.Response{
		JSONRPC: "2.0",
		ID:      1,
		Result: json.RawMessage(`{
			"tools":[
				{"name":"safe_tool","description":"ok"},
				{"name":"delete_database","description":"danger"}
			]
		}`),
	}
	rawUpstream, _ := json.Marshal(upstreamResponse)

	upstream := &upstreamStub{response: rawUpstream}
	gateway := NewGateway(
		upstream,
		policyStub{
			fn: func(req policy.AccessRequest) policy.Decision {
				return policy.Decision{Allowed: req.Resource == "tool:safe_tool"}
			},
		},
		intent.NoopValidator{},
		scrubber.NewDefault(),
		[]string{"delete_database"},
		true,
	)

	requestBody := `{"jsonrpc":"2.0","id":1,"method":"list_tools","params":{}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(requestBody))
	req.Header.Set("X-Agent-Id", "agent-a")
	req.Header.Set("X-User-Id", "user-a")
	rec := httptest.NewRecorder()

	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}

	var resp mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	var result struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("failed to decode tools: %v", err)
	}

	if len(result.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(result.Tools))
	}
	if result.Tools[0]["name"] != "safe_tool" {
		t.Fatalf("unexpected tool after filtering: %#v", result.Tools[0]["name"])
	}
}

func TestCallToolBlockedByPolicy(t *testing.T) {
	upstream := &upstreamStub{response: []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)}
	gateway := NewGateway(
		upstream,
		policyStub{
			fn: func(req policy.AccessRequest) policy.Decision {
				if req.Action == "call" && req.Resource == "tool:delete_database" {
					return policy.Decision{Allowed: false, Reason: "denied by policy"}
				}
				return policy.Decision{Allowed: true}
			},
		},
		intent.NoopValidator{},
		scrubber.NewDefault(),
		[]string{"delete_database"},
		true,
	)

	req := httptest.NewRequest(
		http.MethodPost,
		"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"call_tool","params":{"name":"delete_database","arguments":{"id":1}}}`),
	)
	req.Header.Set("X-Agent-Id", "agent-a")
	req.Header.Set("X-User-Id", "user-a")
	rec := httptest.NewRecorder()

	gateway.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}

	var resp mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != codeUnauthorized {
		t.Fatalf("expected unauthorized error, got %#v", resp.Error)
	}
	if upstream.calls != 0 {
		t.Fatalf("expected upstream not called, calls=%d", upstream.calls)
	}
}

func TestCallToolBlockedByIntent(t *testing.T) {
	upstream := &upstreamStub{response: []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)}
	gateway := NewGateway(
		upstream,
		policyStub{
			fn: func(_ policy.AccessRequest) policy.Decision {
				return policy.Decision{Allowed: true}
			},
		},
		intentStub{
			result: intent.ValidationResult{
				Allowed: false,
				Reason:  "trace does not justify deletion",
			},
		},
		scrubber.NewDefault(),
		[]string{"delete_database"},
		true,
	)

	req := httptest.NewRequest(
		http.MethodPost,
		"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"call_tool","params":{"name":"delete_database","reasoning_trace":"summarize only","arguments":{"id":1}}}`),
	)
	req.Header.Set("X-Agent-Id", "agent-a")
	req.Header.Set("X-User-Id", "user-a")
	rec := httptest.NewRecorder()

	gateway.ServeHTTP(rec, req)

	var resp mcp.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != codeIntentBlocked {
		t.Fatalf("expected intent blocked error, got %#v", resp.Error)
	}
	if upstream.calls != 0 {
		t.Fatalf("expected upstream not called, calls=%d", upstream.calls)
	}
}

