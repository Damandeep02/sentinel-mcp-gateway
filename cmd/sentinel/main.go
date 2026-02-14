package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"sentinel/internal/intent"
	"sentinel/internal/policy"
	"sentinel/internal/proxy"
	"sentinel/internal/scrubber"
	"sentinel/internal/transport"
)

func main() {
	listenAddr := getEnv("SENTINEL_LISTEN_ADDR", ":8080")
	upstreamURL := strings.TrimSpace(os.Getenv("SENTINEL_UPSTREAM_URL"))
	if upstreamURL == "" {
		log.Fatal("SENTINEL_UPSTREAM_URL is required")
	}

	upstreamTimeout := durationFromMs("SENTINEL_UPSTREAM_TIMEOUT_MS", 2500)
	intentTimeout := durationFromMs("SENTINEL_INTENT_TIMEOUT_MS", 350)
	openFGATimeout := durationFromMs("SENTINEL_OPENFGA_TIMEOUT_MS", 300)

	policyEngine := buildPolicyEngine(openFGATimeout)
	intentValidator := buildIntentValidator(intentTimeout)

	highRiskTools := splitCSV(
		getEnv("SENTINEL_HIGH_RISK_TOOLS", "delete_file,delete_database,drop_table,exec_shell"),
	)
	failClosed := strings.EqualFold(getEnv("SENTINEL_INTENT_FAIL_CLOSED", "true"), "true")

	gateway := proxy.NewGateway(
		transport.NewHTTPUpstream(upstreamURL, upstreamTimeout),
		policyEngine,
		intentValidator,
		scrubber.NewDefault(),
		highRiskTools,
		failClosed,
	)

	mux := http.NewServeMux()
	mux.Handle("/mcp", gateway)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	log.Printf("sentinel listening on %s proxying %s", listenAddr, upstreamURL)
	if err := http.ListenAndServe(listenAddr, mux); err != nil {
		log.Fatal(err)
	}
}

func buildPolicyEngine(openFGATimeout time.Duration) policy.Engine {
	mode := strings.ToLower(getEnv("SENTINEL_POLICY_MODE", "memory"))
	switch mode {
	case "openfga":
		return policy.NewOpenFGAEngine(
			os.Getenv("SENTINEL_OPENFGA_URL"),
			os.Getenv("SENTINEL_OPENFGA_STORE_ID"),
			os.Getenv("SENTINEL_OPENFGA_MODEL_ID"),
			openFGATimeout,
		)
	default:
		rules := policy.ParseRules(os.Getenv("SENTINEL_ALLOW_RULES"))
		if len(rules) == 0 {
			log.Println("warning: SENTINEL_ALLOW_RULES empty; all operations will be denied in memory mode")
		}
		return policy.NewMemoryEngine(rules)
	}
}

func buildIntentValidator(timeout time.Duration) intent.Validator {
	url := strings.TrimSpace(os.Getenv("SENTINEL_INTENT_URL"))
	if url == "" {
		return intent.NoopValidator{}
	}
	return intent.NewHTTPValidator(url, timeout)
}

func getEnv(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func durationFromMs(key string, fallbackMs int) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return time.Duration(fallbackMs) * time.Millisecond
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return time.Duration(fallbackMs) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

