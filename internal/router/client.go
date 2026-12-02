package router

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = 4 << 20

// Client talks to 9Router's dashboard/API. It deliberately bypasses
// HTTP_PROXY/HTTPS_PROXY: 9Router is a local/LAN service and must never be
// routed through the egress proxy.
type Client struct {
	Base  string
	http  *http.Client
	plain *http.Client
}

// NewClient creates a client for base, e.g. http://9router:20128.
func NewClient(base string, timeout time.Duration) *Client {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	plainTransport := transport.Clone()
	return &Client{
		Base:  strings.TrimRight(base, "/"),
		http:  &http.Client{Transport: transport, Jar: jar, Timeout: timeout},
		plain: &http.Client{Transport: plainTransport, Timeout: timeout},
	}
}

// WithTimeout returns a shallow copy using a different request timeout.
func (c *Client) WithTimeout(timeout time.Duration) *Client {
	cp := *c
	cp.http = &http.Client{Transport: c.http.Transport, Jar: c.http.Jar, Timeout: timeout}
	cp.plain = &http.Client{Transport: c.plain.Transport, Timeout: timeout}
	return &cp
}

func (c *Client) do(ctx context.Context, method, path string, body any, headers map[string]string, useCookies bool) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := c.http
	if !useCookies {
		client = c.plain
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, data, err
	}
	return resp.StatusCode, data, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, headers map[string]string, useCookies bool) (int, []byte, map[string]any, error) {
	status, raw, err := c.do(ctx, method, path, body, headers, useCookies)
	if err != nil {
		return status, raw, nil, err
	}
	var decoded map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	return status, raw, decoded, nil
}

// Health returns true when /api/health reports {"ok":true}.
func (c *Client) Health(ctx context.Context) (bool, error) {
	status, raw, decoded, err := c.doJSON(ctx, http.MethodGet, "/api/health", nil, nil, false)
	if err != nil {
		return false, err
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("health http=%d body=%s", status, truncate(raw, 200))
	}
	ok, _ := decoded["ok"].(bool)
	return ok, nil
}

// Version returns the 9Router version string, or a short JSON snippet.
func (c *Client) Version(ctx context.Context) string {
	_, raw, decoded, err := c.doJSON(ctx, http.MethodGet, "/api/version", nil, nil, false)
	if err != nil || decoded == nil {
		return ""
	}
	for _, key := range []string{"version", "currentVersion"} {
		if v, ok := decoded[key].(string); ok && v != "" {
			return v
		}
	}
	return truncate(raw, 120)
}

// Login authenticates against the dashboard and stores the session cookie.
func (c *Client) Login(ctx context.Context, password string) error {
	status, raw, decoded, err := c.doJSON(ctx, http.MethodPost, "/api/auth/login",
		map[string]any{"password": password}, nil, true)
	if err != nil {
		return err
	}
	if must, _ := decoded["mustChangePassword"].(bool); must {
		return ErrMustChangePassword
	}
	if status != http.StatusOK {
		return fmt.Errorf("login http=%d body=%s", status, truncate(raw, 300))
	}
	if success, ok := decoded["success"].(bool); !ok || !success {
		return fmt.Errorf("login rejected: %s", truncate(raw, 300))
	}
	return nil
}

// ListPools returns all configured proxy pools.
func (c *Client) ListPools(ctx context.Context) ([]Pool, error) {
	status, raw, decoded, err := c.doJSON(ctx, http.MethodGet, "/api/proxy-pools", nil, nil, true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pools http=%d body=%s", status, truncate(raw, 200))
	}
	var out struct {
		ProxyPools []Pool `json:"proxyPools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode pools: %w", err)
	}
	_ = decoded
	return out.ProxyPools, nil
}

// CreatePool creates a pool and returns its id.
func (c *Client) CreatePool(ctx context.Context, spec PoolSpec) (string, error) {
	status, raw, decoded, err := c.doJSON(ctx, http.MethodPost, "/api/proxy-pools", spec, nil, true)
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return "", fmt.Errorf("create pool http=%d body=%s", status, truncate(raw, 300))
	}
	if pool, ok := decoded["proxyPool"].(map[string]any); ok {
		if id, _ := pool["id"].(string); id != "" {
			return id, nil
		}
	}
	var out struct {
		ProxyPool Pool `json:"proxyPool"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode created pool: %w", err)
	}
	if out.ProxyPool.ID == "" {
		return "", fmt.Errorf("create pool returned no id: %s", truncate(raw, 300))
	}
	return out.ProxyPool.ID, nil
}

// UpdatePool replaces the mutable fields of a pool.
func (c *Client) UpdatePool(ctx context.Context, id string, spec PoolSpec) error {
	status, raw, _, err := c.doJSON(ctx, http.MethodPut, "/api/proxy-pools/"+url.PathEscape(id), spec, nil, true)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("update pool http=%d body=%s", status, truncate(raw, 300))
	}
	return nil
}

// TestPool asks 9Router to test the pool from its own network namespace.
// 9Router sets isActive=result.ok, so a failed test deactivates the pool;
// callers must reactivate or update the pool before the next candidate.
func (c *Client) TestPool(ctx context.Context, id string) (TestResult, error) {
	status, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/proxy-pools/"+url.PathEscape(id)+"/test", nil, nil, true)
	if err != nil {
		return TestResult{}, err
	}
	var result TestResult
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &result)
	}
	if status != http.StatusOK {
		return result, fmt.Errorf("test pool http=%d body=%s", status, truncate(raw, 300))
	}
	return result, nil
}

// Settings returns the full dashboard settings object.
func (c *Client) Settings(ctx context.Context) (map[string]any, error) {
	status, raw, decoded, err := c.doJSON(ctx, http.MethodGet, "/api/settings", nil, nil, true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("settings http=%d body=%s", status, truncate(raw, 200))
	}
	return decoded, nil
}

// PatchSettings shallow-merges body into dashboard settings.
func (c *Client) PatchSettings(ctx context.Context, body map[string]any) error {
	status, raw, _, err := c.doJSON(ctx, http.MethodPatch, "/api/settings", body, nil, true)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("patch settings http=%d body=%s", status, truncate(raw, 300))
	}
	return nil
}

// EnableUserWallDetection turns on 9Router's request-details log. It is
// off by default, and without it the guard never sees a user chat error:
// the guard would only react to its own periodic probes. Existing
// observability limits are left untouched.
func (c *Client) EnableUserWallDetection(ctx context.Context) error {
	return c.PatchSettings(ctx, map[string]any{"enableObservability": true})
}

// BindProviderPool sets providerStrategies[provider].proxyPoolId and removes
// rotateStrategy, which 9Router would otherwise use to override the binding.
func (c *Client) BindProviderPool(ctx context.Context, provider, poolID string) error {
	settings, err := c.Settings(ctx)
	if err != nil {
		return err
	}
	strategies := map[string]any{}
	if raw, ok := settings["providerStrategies"].(map[string]any); ok {
		for k, v := range raw {
			strategies[k] = v
		}
	}
	entry := map[string]any{}
	if raw, ok := strategies[provider].(map[string]any); ok {
		for k, v := range raw {
			entry[k] = v
		}
	}
	entry["proxyPoolId"] = poolID
	delete(entry, "rotateStrategy")
	strategies[provider] = entry
	if err := c.PatchSettings(ctx, map[string]any{"providerStrategies": strategies}); err != nil {
		return err
	}

	// Read back and verify. A PATCH that silently drops the key would leave
	// OpenCode Free direct, which is exactly the leak we must prevent.
	settings, err = c.Settings(ctx)
	if err != nil {
		return err
	}
	verify := map[string]any{}
	if raw, ok := settings["providerStrategies"].(map[string]any); ok {
		verify = raw
	}
	got := ""
	if raw, ok := verify[provider].(map[string]any); ok {
		got, _ = raw["proxyPoolId"].(string)
	}
	if got != poolID {
		return fmt.Errorf("binding mismatch: got %q want %q", got, poolID)
	}
	if raw, ok := verify[provider].(map[string]any); ok {
		if rotate, exists := raw["rotateStrategy"]; exists {
			if s, _ := rotate.(string); s != "" && s != "none" {
				return fmt.Errorf("rotateStrategy still %q; 9Router would ignore proxyPoolId", s)
			}
		}
	}
	return nil
}

// ListKeys returns API key records.
func (c *Client) ListKeys(ctx context.Context) ([]APIKeyRecord, error) {
	status, raw, _, err := c.doJSON(ctx, http.MethodGet, "/api/keys", nil, nil, true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list keys http=%d body=%s", status, truncate(raw, 200))
	}
	var out struct {
		Keys []APIKeyRecord `json:"keys"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode keys: %w", err)
	}
	return out.Keys, nil
}

// CreateKey creates a named API key.
func (c *Client) CreateKey(ctx context.Context, name string) (APIKeyRecord, error) {
	status, raw, _, err := c.doJSON(ctx, http.MethodPost, "/api/keys", map[string]any{"name": name}, nil, true)
	if err != nil {
		return APIKeyRecord{}, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return APIKeyRecord{}, fmt.Errorf("create key http=%d body=%s", status, truncate(raw, 300))
	}
	var record APIKeyRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return APIKeyRecord{}, fmt.Errorf("decode created key: %w", err)
	}
	if record.KeyValue() == "" {
		return APIKeyRecord{}, fmt.Errorf("create key returned no secret: %s", truncate(raw, 300))
	}
	return record, nil
}

// ValidateAPIKey returns "valid", "invalid", or "unknown" using /v1/models.
func (c *Client) ValidateAPIKey(ctx context.Context, key string) string {
	status, _, err := c.do(ctx, http.MethodGet, "/v1/models",
		nil, map[string]string{"Authorization": "Bearer " + key}, false)
	if err != nil {
		return "unknown"
	}
	switch status {
	case http.StatusOK:
		return "valid"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "invalid"
	default:
		return "unknown"
	}
}

// Models returns the model ids exposed by /v1/models for key.
func (c *Client) Models(ctx context.Context, key string) ([]string, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/models",
		nil, map[string]string{"Authorization": "Bearer " + key}, false)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("models http=%d body=%s", status, truncate(raw, 200))
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode models: %w", err)
	}
	ids := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		if m.ID != "" {
			ids = append(ids, m.ID)
		}
	}
	return ids, nil
}

// Chat sends a minimal streaming chat completion and returns status + body.
// The session hint is unique per call: smoke runs are fresh chats, so a
// previously limited probe chat cannot mask the current egress state.
func (c *Client) Chat(ctx context.Context, key, model string) (int, string, error) {
	body := map[string]any{
		"model":      model,
		"messages":   []map[string]string{{"role": "user", "content": "reply OK"}},
		"stream":     true,
		"max_tokens": 8,
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/chat/completions", body, map[string]string{
		"Authorization": "Bearer " + key,
		"x-session-id":  fmt.Sprintf("ocproxyhop-smoke-%d", time.Now().UnixNano()),
	}, false)
	if err != nil {
		return 0, "", err
	}
	return status, string(raw), nil
}

func truncate(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
