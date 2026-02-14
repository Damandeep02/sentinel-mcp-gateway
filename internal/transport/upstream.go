package transport

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

type Caller interface {
	Call(ctx context.Context, payload []byte, inboundHeaders http.Header) ([]byte, int, error)
}

type HTTPUpstream struct {
	URL    string
	Client *http.Client
}

func NewHTTPUpstream(url string, timeout time.Duration) *HTTPUpstream {
	return &HTTPUpstream{
		URL: strings.TrimSpace(url),
		Client: &http.Client{
			Timeout: timeout,
		},
	}
}

func (u *HTTPUpstream) Call(ctx context.Context, payload []byte, inboundHeaders http.Header) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	copyHeaders(req.Header, inboundHeaders)

	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func copyHeaders(dst, src http.Header) {
	for k, values := range src {
		key := http.CanonicalHeaderKey(k)
		if key == "Authorization" || strings.HasPrefix(key, "X-") {
			for _, v := range values {
				dst.Add(key, v)
			}
		}
	}
}

