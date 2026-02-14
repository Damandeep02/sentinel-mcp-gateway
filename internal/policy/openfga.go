package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type OpenFGAEngine struct {
	Endpoint   string
	StoreID    string
	ModelID    string
	HTTPClient *http.Client
}

func NewOpenFGAEngine(endpoint, storeID, modelID string, timeout time.Duration) *OpenFGAEngine {
	return &OpenFGAEngine{
		Endpoint: strings.TrimRight(endpoint, "/"),
		StoreID:  storeID,
		ModelID:  modelID,
		HTTPClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (e *OpenFGAEngine) Authorize(ctx context.Context, req AccessRequest) (Decision, error) {
	if e.Endpoint == "" || e.StoreID == "" {
		return Decision{Allowed: false, Reason: "openfga not configured"}, nil
	}

	payload := map[string]any{
		"tuple_key": map[string]string{
			"user":     "agent:" + req.AgentID,
			"relation": req.Action,
			"object":   req.Resource,
		},
	}
	if e.ModelID != "" {
		payload["authorization_model_id"] = e.ModelID
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return Decision{}, err
	}

	url := fmt.Sprintf("%s/stores/%s/check", e.Endpoint, e.StoreID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return Decision{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := e.HTTPClient.Do(httpReq)
	if err != nil {
		return Decision{}, err
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return Decision{}, err
	}
	if httpResp.StatusCode >= 300 {
		return Decision{Allowed: false, Reason: "openfga denied"}, nil
	}

	var parsed struct {
		Allowed bool `json:"allowed"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Decision{}, err
	}

	if parsed.Allowed {
		return Decision{Allowed: true, Reason: "openfga allow"}, nil
	}
	return Decision{Allowed: false, Reason: "openfga deny"}, nil
}

