package policy

import (
	"context"
	"path"
	"strings"
)

type Rule struct {
	UserPattern     string
	AgentPattern    string
	ActionPattern   string
	ResourcePattern string
}

type MemoryEngine struct {
	rules []Rule
}

func NewMemoryEngine(rules []Rule) *MemoryEngine {
	return &MemoryEngine{rules: rules}
}

func (e *MemoryEngine) Authorize(_ context.Context, req AccessRequest) (Decision, error) {
	for _, rule := range e.rules {
		if matches(rule.UserPattern, req.UserID) &&
			matches(rule.AgentPattern, req.AgentID) &&
			matches(rule.ActionPattern, req.Action) &&
			matches(rule.ResourcePattern, req.Resource) {
			return Decision{Allowed: true, Reason: "matched memory rule"}, nil
		}
	}
	return Decision{Allowed: false, Reason: "no matching rule"}, nil
}

func ParseRules(raw string) []Rule {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	entries := strings.Split(raw, ",")
	rules := make([]Rule, 0, len(entries))
	for _, entry := range entries {
		parts := strings.Split(strings.TrimSpace(entry), "|")
		if len(parts) != 4 {
			continue
		}
		rules = append(rules, Rule{
			UserPattern:     normalize(parts[0]),
			AgentPattern:    normalize(parts[1]),
			ActionPattern:   normalize(parts[2]),
			ResourcePattern: normalize(parts[3]),
		})
	}
	return rules
}

func normalize(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "*"
	}
	return s
}

func matches(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return ok
}

