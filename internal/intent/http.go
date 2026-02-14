package intent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type HTTPValidator struct {
	Endpoint   string
	HTTPClient *http.Client
}

func NewHTTPValidator(endpoint string, timeout time.Duration) *HTTPValidator {
	return &HTTPValidator{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (v *HTTPValidator) Validate(ctx context.Context, req ValidationRequest) (ValidationResult, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return ValidationResult{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.Endpoint, bytes.NewReader(data))
	if err != nil {
		return ValidationResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := v.HTTPClient.Do(httpReq)
	if err != nil {
		return ValidationResult{}, err
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return ValidationResult{}, err
	}
	if httpResp.StatusCode >= 300 {
		return ValidationResult{}, fmt.Errorf("intent endpoint status %d", httpResp.StatusCode)
	}

	var parsed ValidationResult
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ValidationResult{}, err
	}
	return parsed, nil
}

