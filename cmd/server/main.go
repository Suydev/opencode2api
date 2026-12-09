// Command server is the Vercel entrypoint for opencode2api.
//
// Vercel's Go server mode runs a binary that must listen on $PORT and has
// only one port, no persistent disk, and no config file. This wrapper
// therefore builds config.json from environment variables into the temp
// dir and serves the same gateway handler as cmd/opencode2api, with the
// management WebUI mounted on the same port (upstream gives it a second
// port; their route sets do not collide).
//
// Environment variables:
//
//	PORT                        listen port (Vercel sets this; default 8080)
//	OPENCODE2API_SERVER_KEYS    comma-separated local API keys clients use
//	                            (fallback: OPENCODE2API_SERVER_KEY, then
//	                            SERVER_KEY). Required unless a default is
//	                            compiled in — startup fails without one.
//	OPENCODE2API_ZEN_KEYS       comma-separated OpenCode Zen keys (optional)
//	OPENCODE2API_GO_KEYS        comma-separated OpenCode Zen Go keys (optional)
//	OPENCODE2API_ANONYMOUS      "true" (default) enables the keyless free lane
//	OPENCODE2API_PREFER         "go" (default) or "zen"
//	OPENCODE2API_PROXIES        comma-separated proxies (default "direct")
//	OPENCODE2API_WEBUI_PASSWORD dashboard password; when set, the WebUI is
//	                            served at / on the same port (login user:
//	                            OPENCODE2API_WEBUI_USERNAME, default "admin")
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/argon2"

	adminui "opencode2api/internal/admin"
	"opencode2api/internal/config"
	"opencode2api/internal/gateway"
	"opencode2api/internal/telemetry"
)

var version = "vercel"

func splitKeys(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func proxies() []string {
	if v := splitKeys(os.Getenv("OPENCODE2API_PROXIES")); len(v) > 0 {
		return v
	}
	return []string{"direct"}
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// webuiConfig builds the WebUI section. The dashboard is enabled only
// when OPENCODE2API_WEBUI_PASSWORD is set (≥10 chars, enforced by config
// validation). Username defaults to "admin".
//
// The password is stored as a pre-computed argon2id hash, never as
// plaintext: config.HashPassword salts randomly, so letting the loader
// hash the plaintext on every cold start would give every Vercel
// instance a DIFFERENT password hash — and with it a different session
// AuthVersion fingerprint and signing key, invalidating dashboard
// sessions at every instance hop. A deterministic salt (derived from
// the username) keeps the hash identical across instances, which is
// what a persisted config file gives a normal deployment. The salt is
// not a secret and the plaintext stays only in the env var.
func webuiConfig() map[string]any {
	password := strings.TrimSpace(os.Getenv("OPENCODE2API_WEBUI_PASSWORD"))
	username := strings.TrimSpace(os.Getenv("OPENCODE2API_WEBUI_USERNAME"))
	if username == "" {
		username = "admin"
	}
	cfg := map[string]any{
		"enabled":             password != "",
		"listen":              "127.0.0.1:8081",
		"username":            username,
		"session_ttl_minutes": 720,
	}
	if password != "" {
		cfg["password_hash"] = deterministicPasswordHash(username, password)
	}
	return cfg
}

// deterministicPasswordHash returns the argon2id encoding
// config.VerifyPassword expects (same parameters as
// config.HashPassword), with a fixed salt derived from the username so
// the result is stable across processes.
func deterministicPasswordHash(username, password string) string {
	saltSum := sha256.Sum256([]byte("opencode2api-webui-salt-v1:" + username))
	salt := saltSum[:16]
	key := argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", 64*1024, 3, 2,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

func writeConfig(dir, listen string) (string, error) {
	serverKeys := splitKeys(firstEnv("OPENCODE2API_SERVER_KEYS", "OPENCODE2API_SERVER_KEY", "SERVER_KEY"))
	if len(serverKeys) == 0 {
		// Local/dev fallback only; production must set a real key via env.
		serverKeys = []string{"change-this-local-key"}
	}
	anonymous := !strings.EqualFold(strings.TrimSpace(os.Getenv("OPENCODE2API_ANONYMOUS")), "false")
	prefer := strings.ToLower(strings.TrimSpace(os.Getenv("OPENCODE2API_PREFER")))
	if prefer != "zen" && prefer != "go" {
		prefer = "go"
	}
	cfg := map[string]any{
		"listen":      listen,
		"server_keys": serverKeys,
		"zen_keys":    splitKeys(os.Getenv("OPENCODE2API_ZEN_KEYS")),
		"go_keys":     splitKeys(os.Getenv("OPENCODE2API_GO_KEYS")),
		"anonymous":   anonymous,
		"warp":        map[string]any{"enabled": false, "pool_size": 2, "stack": "ipv6", "source_ipv6": ""},
		"proxies":     proxies(),
		"proxyfile":   "",
		"upstream": map[string]any{
			"zen":       "https://opencode.ai/zen",
			"go":        "https://opencode.ai/zen/go",
			"anonymous": "https://opencode.ai/inference",
		},
		"retry":       map[string]any{"max_attempts": 3, "timeout_seconds": 120},
		"models":      map[string]any{"refresh_seconds": 300, "protocols": map[string]any{}, "free_only": false, "active_probes": false},
		"performance": map[string]any{"max_idle_conns": 256, "max_idle_conns_per_host": 64, "max_conns_per_host": 0, "idle_conn_timeout_seconds": 120, "connect_timeout_seconds": 5, "failure_cooldown_seconds": 15, "attempt_timeout_seconds": 0, "first_event_timeout_seconds": 0, "max_anonymous_exits": 8, "free_tier_block_seconds": 900},
		"logging":     map[string]any{"level": "info", "ring_size": 500, "dump_request_bodies": false},
		// The WebUI is mounted on the same port as the API (see main), so
		// its configured listen address is never bound; it only has to be
		// non-empty for validation. It is enabled when a dashboard
		// password is configured.
		"webui":     webuiConfig(),
		"prefer":    prefer,
		"reasoning": map[string]any{"effort": "high", "effort_by_model": map[string]any{}},
		"rotation": map[string]any{
			"sota":                 map[string]any{"alias": "sota", "order": []string{"deepseek-v4.1-flash", "glm-5.3", "grok-4.6", "kimi-k3", "qwen3.8-max"}},
			"sweet":                map[string]any{"alias": "sweet", "order": []string{}},
			"first_output_seconds": 30,
		},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// warmup gives the gateway's background model-catalog refresh time to
// succeed before the port opens. On Vercel an instance's CPU is only
// guaranteed while it is starting or answering a request, and the first
// refresh round routinely loses to cold-start network setup (DNS and
// egress are not ready in the first milliseconds), with the next round
// 300s away — long after the instance has frozen. Reloading starts a
// fresh refresh round immediately and keeps the catalog state reached
// so far, so retrying here until models appear makes the first real
// request fast and useful. Serving starts regardless after the budget.
func warmup(ctx context.Context, manager *gateway.RuntimeController, logger *slog.Logger) {
	deadline := time.Now().Add(100 * time.Second)
	for attempt := 1; ; attempt++ {
		if healthReady(manager) {
			logger.Info("warmup complete", "attempt", attempt)
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			logger.Warn("warmup budget exhausted; serving anyway")
			return
		}
		if attempt > 1 {
			if _, err := manager.Reload(); err != nil {
				logger.Warn("warmup reload failed", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// healthReady reports whether the gateway could actually serve a
// completion right now, by asking its own /healthz handler in-process.
// A catalog restored from the on-disk cache is not enough: it goes
// stale and says nothing about live upstream reachability, so readiness
// requires a fresh (non-stale) catalog AND at least one healthy proxy.
// Instances that skipped this check were observed serving a cached
// catalog with every proxy dead — models listed, completions failing.
func healthReady(manager *gateway.RuntimeController) bool {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	manager.Handler().ServeHTTP(rec, req)
	var body struct {
		Ready  bool `json:"ready"`
		Models struct {
			Total int  `json:"total"`
			Stale bool `json:"stale"`
		} `json:"models"`
		Proxies struct {
			Healthy int `json:"healthy"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		return false
	}
	return body.Ready && body.Models.Total > 0 && !body.Models.Stale && body.Proxies.Healthy > 0
}

// combinedHandler mounts the gateway API and the management WebUI on
// the single port Vercel provides. Upstream serves the WebUI from a
// second port, but the two route sets do not collide — the gateway owns
// /v1/* and /healthz, the WebUI owns /api/* and the SPA at / — so one
// listener can serve both: API paths go to the gateway, everything else
// to the WebUI. With the WebUI disabled, / falls back to a small info
// page (rootHandler) instead of the gateway's bare 404.
func combinedHandler(manager *gateway.RuntimeController, monitor *telemetry.Metrics, hub *telemetry.LogBroker, logger *slog.Logger, webuiEnabled bool) http.Handler {
	gatewayHandler := manager.Handler()
	if !webuiEnabled {
		return rootHandler(gatewayHandler)
	}
	adminHandler := adminui.New(manager, monitor, hub, logger).Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" || p == "/v1" || strings.HasPrefix(p, "/v1/") {
			gatewayHandler.ServeHTTP(w, r)
			return
		}
		adminHandler.ServeHTTP(w, r)
	})
}

// rootHandler serves a small human-readable page at / so opening the
// deployment URL in a browser shows the service instead of the
// gateway's bare 404 (the gateway itself has no root route). Every
// other path goes to the gateway handler unchanged.
func rootHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(rootPage))
			return
		}
		next.ServeHTTP(w, r)
	})
}

const rootPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>opencode2api</title>
<style>body{font-family:system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1rem;line-height:1.55}code{background:#8882;padding:.1em .35em;border-radius:.3em}li{margin:.3rem 0}</style>
</head><body>
<h1>opencode2api</h1>
<p>OpenCode Zen / Zen Go exposed as an OpenAI- and Anthropic-compatible API. This is an API endpoint, not a website — point a client at it:</p>
<ul>
<li>Base URL: <code>/v1</code> (e.g. <code>https://opencode2api-peach.vercel.app/v1</code>)</li>
<li>Auth: <code>Authorization: Bearer &lt;server key&gt;</code> or <code>x-api-key: &lt;server key&gt;</code></li>
<li><code>GET /v1/models</code> · <code>POST /v1/chat/completions</code> · <code>POST /v1/responses</code> · <code>POST /v1/messages</code></li>
<li>Status: <a href="/healthz">/healthz</a></li>
</ul>
</body></html>
`

func main() {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}
	listen := ":" + port
	stateDir := filepath.Join(os.TempDir(), "opencode2api")
	configPath, err := writeConfig(stateDir, listen)
	if err != nil {
		slog.Error("write config", "error", err)
		os.Exit(1)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		slog.Error("configuration error", "error", err)
		os.Exit(1)
	}
	cfg.Listen = listen

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	level := new(slog.LevelVar)
	telemetry.SetLogLevel(level, cfg.Logging.Level)
	hub := telemetry.LogHub(cfg.Logging.RingSize)
	redactor := config.SecretRedactor()
	redactor.Replace(cfg)
	logFile := telemetry.NewLogFile()
	defer logFile.Close()
	logger := telemetry.StructuredLogger(level, hub, redactor, logFile)
	if err := logFile.Apply(cfg.LogFilePath(configPath)); err != nil {
		logger.Warn("log file path could not be applied; console logging continues", "component", "logging", "event", "log_file_open_failed", "error", err)
	}
	monitor := telemetry.Monitor()
	manager, err := gateway.RuntimeManager(ctx, configPath, cfg, logger, monitor, hub, redactor, level, logFile)
	if err != nil {
		logger.Error("failed to initialize runtime", "error", err)
		os.Exit(1)
	}
	defer manager.Shutdown()

	warmup(ctx, manager, logger)

	server := &http.Server{
		Addr: listen, Handler: combinedHandler(manager, monitor, hub, logger, cfg.WebUI.Enabled),
		ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	logger.Info("server listening", "address", listen, "version", version)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}
