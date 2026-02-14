package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"sentinel/internal/intent"
	"sentinel/internal/mcp"
	"sentinel/internal/policy"
	"sentinel/internal/scrubber"
	"sentinel/internal/transport"
)

const (
	codeUnauthorized     = -32001
	codeIntentBlocked    = -32003
	codeInvalidRequest   = -32600
	codeInternal         = -32603
	maxInboundBody int64 = 10 << 20
)

type SessionContext struct {
	UserID         string
	AgentID        string
	SessionID      string
	ReasoningTrace string
}

type Gateway struct {
	upstream                 transport.Caller
	policy                   policy.Engine
	intentValidator          intent.Validator
	scrubber                 scrubber.Scrubber
	highRiskTools            map[string]struct{}
	failClosedOnIntentErrors bool
}

func NewGateway(
	upstream transport.Caller,
	policyEngine policy.Engine,
	intentValidator intent.Validator,
	redactor scrubber.Scrubber,
	highRiskTools []string,
	failClosedOnIntentErrors bool,
) *Gateway {
	riskMap := make(map[string]struct{}, len(highRiskTools))
	for _, tool := range highRiskTools {
		trimmed := strings.TrimSpace(tool)
		if trimmed != "" {
			riskMap[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	return &Gateway{
		upstream:                 upstream,
		policy:                   policyEngine,
		intentValidator:          intentValidator,
		scrubber:                 redactor,
		highRiskTools:            riskMap,
		failClosedOnIntentErrors: failClosedOnIntentErrors,
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxInboundBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, mcp.ErrorResponse(nil, codeInvalidRequest, "invalid body", nil))
		return
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeJSON(w, http.StatusBadRequest, mcp.ErrorResponse(nil, codeInvalidRequest, "empty body", nil))
		return
	}

	ctx := r.Context()
	session := sessionFromHeaders(r.Header)
	if trimmed[0] == '[' {
		g.handleBatch(ctx, w, r.Header, session, body)
		return
	}

	resp, hasResponse := g.handleOne(ctx, r.Header, session, body)
	if !hasResponse {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (g *Gateway) handleBatch(
	ctx context.Context,
	w http.ResponseWriter,
	headers http.Header,
	session SessionContext,
	body []byte,
) {
	var requests []json.RawMessage
	if err := json.Unmarshal(body, &requests); err != nil {
		writeJSON(w, http.StatusBadRequest, mcp.ErrorResponse(nil, codeInvalidRequest, "invalid batch payload", nil))
		return
	}

	responses := make([]mcp.Response, 0, len(requests))
	for _, rawReq := range requests {
		resp, ok := g.handleOne(ctx, headers, session, rawReq)
		if ok {
			responses = append(responses, resp)
		}
	}
	if len(responses) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, responses)
}

func (g *Gateway) handleOne(
	ctx context.Context,
	headers http.Header,
	session SessionContext,
	rawReq []byte,
) (mcp.Response, bool) {
	var req mcp.Request
	if err := json.Unmarshal(rawReq, &req); err != nil {
		return mcp.ErrorResponse(nil, codeInvalidRequest, "invalid json-rpc request", nil), true
	}
	if req.Method == "" {
		return mcp.ErrorResponse(req.ID, codeInvalidRequest, "method required", nil), req.ID != nil
	}
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}
	req.Params = g.scrubber.SanitizeJSON(req.Params)

	switch req.Method {
	case "list_tools":
		resp, err := g.handleListTools(ctx, headers, session, req)
		if err != nil {
			return mcp.ErrorResponse(req.ID, codeInternal, err.Error(), nil), req.ID != nil
		}
		return resp, req.ID != nil
	case "call_tool":
		resp, err := g.handleCallTool(ctx, headers, session, req)
		if err != nil {
			return mcp.ErrorResponse(req.ID, codeInternal, err.Error(), nil), req.ID != nil
		}
		return resp, req.ID != nil
	case "read_resource":
		resp, err := g.handleReadResource(ctx, headers, session, req)
		if err != nil {
			return mcp.ErrorResponse(req.ID, codeInternal, err.Error(), nil), req.ID != nil
		}
		return resp, req.ID != nil
	default:
		resp, err := g.forward(ctx, headers, req)
		if err != nil {
			return mcp.ErrorResponse(req.ID, codeInternal, err.Error(), nil), req.ID != nil
		}
		return resp, req.ID != nil
	}
}

func (g *Gateway) handleListTools(
	ctx context.Context,
	headers http.Header,
	session SessionContext,
	req mcp.Request,
) (mcp.Response, error) {
	upstreamResp, err := g.forward(ctx, headers, req)
	if err != nil {
		return mcp.Response{}, err
	}
	if upstreamResp.Error != nil || len(upstreamResp.Result) == 0 {
		return upstreamResp, nil
	}

	filtered, err := g.filterTools(ctx, session, upstreamResp.Result)
	if err != nil {
		return mcp.Response{}, err
	}
	upstreamResp.Result = filtered
	return upstreamResp, nil
}

func (g *Gateway) handleCallTool(
	ctx context.Context,
	headers http.Header,
	session SessionContext,
	req mcp.Request,
) (mcp.Response, error) {
	var params struct {
		Name           string          `json:"name"`
		ToolName       string          `json:"tool_name"`
		Arguments      json.RawMessage `json:"arguments"`
		ReasoningTrace string          `json:"reasoning_trace"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return mcp.ErrorResponse(req.ID, codeInvalidRequest, "invalid call_tool params", nil), nil
	}

	toolName := strings.TrimSpace(params.Name)
	if toolName == "" {
		toolName = strings.TrimSpace(params.ToolName)
	}
	if toolName == "" {
		return mcp.ErrorResponse(req.ID, codeInvalidRequest, "tool name required", nil), nil
	}

	allowed, reason, err := g.authorize(ctx, session, "call", "tool:"+toolName)
	if err != nil {
		return mcp.Response{}, err
	}
	if !allowed {
		return mcp.ErrorResponse(req.ID, codeUnauthorized, "tool access denied", reason), nil
	}

	if g.isHighRisk(toolName) {
		trace := firstNonEmpty(params.ReasoningTrace, session.ReasoningTrace)
		result, err := g.intentValidator.Validate(ctx, intent.ValidationRequest{
			UserID:         session.UserID,
			AgentID:        session.AgentID,
			SessionID:      session.SessionID,
			ToolName:       toolName,
			ReasoningTrace: trace,
			Arguments:      params.Arguments,
		})
		if err != nil && g.failClosedOnIntentErrors {
			return mcp.ErrorResponse(req.ID, codeIntentBlocked, "intent validation failed closed", err.Error()), nil
		}
		if err == nil && !result.Allowed {
			return mcp.ErrorResponse(req.ID, codeIntentBlocked, "intent validation blocked tool call", result.Reason), nil
		}
	}

	return g.forward(ctx, headers, req)
}

func (g *Gateway) handleReadResource(
	ctx context.Context,
	headers http.Header,
	session SessionContext,
	req mcp.Request,
) (mcp.Response, error) {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return mcp.ErrorResponse(req.ID, codeInvalidRequest, "invalid read_resource params", nil), nil
	}
	if strings.TrimSpace(params.URI) == "" {
		return mcp.ErrorResponse(req.ID, codeInvalidRequest, "resource uri required", nil), nil
	}

	allowed, reason, err := g.authorize(ctx, session, "read", "resource:"+params.URI)
	if err != nil {
		return mcp.Response{}, err
	}
	if !allowed {
		return mcp.ErrorResponse(req.ID, codeUnauthorized, "resource access denied", reason), nil
	}

	return g.forward(ctx, headers, req)
}

func (g *Gateway) forward(ctx context.Context, headers http.Header, req mcp.Request) (mcp.Response, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return mcp.Response{}, err
	}

	rawResp, _, err := g.upstream.Call(ctx, payload, headers)
	if err != nil {
		return mcp.Response{}, err
	}

	var resp mcp.Response
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return mcp.Response{}, err
	}
	if resp.JSONRPC == "" {
		resp.JSONRPC = "2.0"
	}
	resp.Result = g.scrubber.SanitizeJSON(resp.Result)
	if resp.Error != nil && resp.Error.Data != nil {
		resp.Error.Data = sanitizeErrorData(g.scrubber, resp.Error.Data)
	}
	return resp, nil
}

func (g *Gateway) filterTools(
	ctx context.Context,
	session SessionContext,
	rawResult json.RawMessage,
) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &obj); err == nil {
		if rawTools, ok := obj["tools"]; ok {
			filtered, err := g.filterToolArray(ctx, session, rawTools)
			if err != nil {
				return nil, err
			}
			obj["tools"] = filtered
			return json.Marshal(obj)
		}
	}

	return g.filterToolArray(ctx, session, rawResult)
}

func (g *Gateway) filterToolArray(
	ctx context.Context,
	session SessionContext,
	rawTools json.RawMessage,
) (json.RawMessage, error) {
	var tools []map[string]any
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return rawTools, nil
	}

	filtered := make([]map[string]any, 0, len(tools))
	for _, tool := range tools {
		name, _ := tool["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		allowed, _, err := g.authorize(ctx, session, "call", "tool:"+name)
		if err != nil {
			return nil, err
		}
		if allowed {
			filtered = append(filtered, tool)
		}
	}
	return json.Marshal(filtered)
}

func (g *Gateway) authorize(
	ctx context.Context,
	session SessionContext,
	action string,
	resource string,
) (bool, string, error) {
	decision, err := g.policy.Authorize(ctx, policy.AccessRequest{
		UserID:    session.UserID,
		AgentID:   session.AgentID,
		SessionID: session.SessionID,
		Action:    action,
		Resource:  resource,
	})
	if err != nil {
		return false, "", err
	}
	return decision.Allowed, decision.Reason, nil
}

func (g *Gateway) isHighRisk(toolName string) bool {
	_, ok := g.highRiskTools[strings.ToLower(strings.TrimSpace(toolName))]
	return ok
}

func sessionFromHeaders(headers http.Header) SessionContext {
	return SessionContext{
		UserID:         firstNonEmpty(headers.Get("X-User-Id"), "unknown-user"),
		AgentID:        firstNonEmpty(headers.Get("X-Agent-Id"), "unknown-agent"),
		SessionID:      firstNonEmpty(headers.Get("X-Session-Id"), "unknown-session"),
		ReasoningTrace: headers.Get("X-Agent-Trace"),
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func sanitizeErrorData(redactor scrubber.Scrubber, data any) any {
	raw, err := json.Marshal(data)
	if err != nil {
		return data
	}
	clean := redactor.SanitizeJSON(raw)

	var out any
	if err := json.Unmarshal(clean, &out); err != nil {
		return data
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

