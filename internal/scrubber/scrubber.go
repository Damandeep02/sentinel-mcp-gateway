package scrubber

import (
	"encoding/json"
	"regexp"
	"strings"
)

type Scrubber interface {
	SanitizeJSON(raw json.RawMessage) json.RawMessage
}

type DefaultScrubber struct {
	sensitiveKeyRx *regexp.Regexp
	emailRx        *regexp.Regexp
	cardRx         *regexp.Regexp
	jwtRx          *regexp.Regexp
	bearerRx       *regexp.Regexp
	keyRx          *regexp.Regexp
}

func NewDefault() *DefaultScrubber {
	return &DefaultScrubber{
		sensitiveKeyRx: regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|private[_-]?key)`),
		emailRx:        regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`),
		cardRx:         regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`),
		jwtRx:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`),
		bearerRx:       regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}\b`),
		keyRx:          regexp.MustCompile(`\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b`),
	}
}

func (s *DefaultScrubber) SanitizeJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}

	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}

	clean := s.walk("", v)
	out, err := json.Marshal(clean)
	if err != nil {
		return raw
	}
	return out
}

func (s *DefaultScrubber) walk(key string, v any) any {
	switch typed := v.(type) {
	case map[string]any:
		for k, val := range typed {
			if s.sensitiveKeyRx.MatchString(k) {
				typed[k] = "[REDACTED]"
				continue
			}
			typed[k] = s.walk(k, val)
		}
		return typed
	case []any:
		for i := range typed {
			typed[i] = s.walk(key, typed[i])
		}
		return typed
	case string:
		return s.scrubString(key, typed)
	default:
		return v
	}
}

func (s *DefaultScrubber) scrubString(key, value string) string {
	if s.sensitiveKeyRx.MatchString(key) {
		return "[REDACTED]"
	}

	redacted := value
	redacted = s.emailRx.ReplaceAllString(redacted, "[EMAIL]")
	redacted = s.cardRx.ReplaceAllString(redacted, "[CARD]")
	redacted = s.jwtRx.ReplaceAllString(redacted, "[JWT]")
	redacted = s.bearerRx.ReplaceAllString(redacted, "Bearer [TOKEN]")
	redacted = s.keyRx.ReplaceAllString(redacted, "[SECRET]")

	if hasLooseSecretPattern(redacted) {
		return "[REDACTED]"
	}
	return redacted
}

func hasLooseSecretPattern(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "api_key=") ||
		strings.Contains(lower, "token=") ||
		strings.Contains(lower, "password=")
}

