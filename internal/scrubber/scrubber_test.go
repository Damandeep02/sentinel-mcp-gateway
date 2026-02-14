package scrubber

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeJSON_RedactsSensitiveData(t *testing.T) {
	s := NewDefault()

	raw := json.RawMessage(`{
		"email":"alice@example.com",
		"token":"sk-1234567890abcdef1234",
		"note":"card 4111 1111 1111 1111 and bearer abcdefghijklmnop",
		"profile":{"password":"abc123"}
	}`)

	out := s.SanitizeJSON(raw)
	encoded := string(out)

	if strings.Contains(encoded, "alice@example.com") {
		t.Fatalf("email was not redacted: %s", encoded)
	}
	if strings.Contains(strings.ToLower(encoded), "sk-1234567890abcdef1234") {
		t.Fatalf("secret key was not redacted: %s", encoded)
	}
	if strings.Contains(encoded, "4111 1111 1111 1111") {
		t.Fatalf("card was not redacted: %s", encoded)
	}
	if strings.Contains(strings.ToLower(encoded), "\"password\":\"abc123\"") {
		t.Fatalf("password value was not redacted: %s", encoded)
	}
}

