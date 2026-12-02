package router

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/state"
)

const (
	openCodeProviderID    = "opencode"
	openCodeProviderAlias = "oc"
	openCodeModelsURL     = "https://opencode.ai/zen/v1/models"
	openCodeClientHeader  = "x-opencode-client"
	openCodeClientValue   = "desktop"
	// Cloudflare returns "Error 1010: Access denied" to requests without a
	// User-Agent (Go's default is treated as a bot). Match the desktop client.
	openCodeUserAgent = "opencode/1.18.31"
)

// openCodeModelsEndpoint is a variable so tests can point it at a local server.
var openCodeModelsEndpoint = openCodeModelsURL

// CustomModel is one row in 9Router's dashboard custom-model store.
type CustomModel struct {
	ProviderAlias string `json:"providerAlias"`
	ID            string `json:"id"`
	Type          string `json:"type"`
	Name          string `json:"name"`
}

// SyncResult summarises one model/header reconciliation.
type SyncResult struct {
	LiveModels int
	Added      []string
	Removed    []string
	Headers    bool
	Error      string
}

type openCodeSyncState struct {
	Managed        []string `json:"managed"`
	ManagedHeaders []string `json:"managed_headers"`
	LastSync       int64    `json:"last_sync"`
	LastError      string   `json:"last_error"`
}

func syncStatePath(cfg config.Config) string {
	return filepath.Join(cfg.StateDir, "opencode-sync.json")
}

// fetchOpenCodeFreeModels reads the real upstream free list. This request is
// intentionally direct: it only discovers model names, never carries user
// traffic, and must work even when the WARP tunnel is being rotated.
func fetchOpenCodeFreeModels(ctx context.Context, timeout time.Duration) ([]CustomModel, error) {
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, openCodeModelsEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(openCodeClientHeader, openCodeClientValue)
	req.Header.Set("User-Agent", openCodeUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("models http=%d body=%s", resp.StatusCode, truncate(raw, 200))
	}
	var doc struct {
		Data   []map[string]any `json:"data"`
		Models []map[string]any `json:"models"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode models: %w", err)
	}
	items := doc.Data
	if len(items) == 0 {
		items = doc.Models
	}
	seen := map[string]bool{}
	var out []CustomModel
	for _, item := range items {
		id, _ := item["id"].(string)
		if id == "" {
			id, _ = item["name"].(string)
		}
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if !strings.HasSuffix(id, "-free") && id != "big-pickle" {
			continue
		}
		if id == "deepseek-v4-flash-free" {
			continue
		}
		name, _ := item["name"].(string)
		if strings.TrimSpace(name) == "" {
			name = id
		}
		seen[id] = true
		out = append(out, CustomModel{
			ProviderAlias: openCodeProviderAlias,
			ID:            id,
			Type:          "llm",
			Name:          name,
		})
	}
	if len(out) == 0 {
		// A schema change or an empty/blocked response must never be read as
		// "every free model was removed": that would delete all managed rows.
		return nil, fmt.Errorf("upstream returned no free models (items=%d)", len(items))
	}
	return out, nil
}

// ListCustomModels returns every dashboard custom model.
func (c *Client) ListCustomModels(ctx context.Context) ([]CustomModel, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/api/models/custom", nil, nil, true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list custom models http=%d body=%s", status, truncate(raw, 200))
	}
	var out struct {
		Models []CustomModel `json:"models"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode custom models: %w", err)
	}
	return out.Models, nil
}

// AddCustomModel creates or updates a dashboard custom model.
func (c *Client) AddCustomModel(ctx context.Context, model CustomModel) error {
	body := map[string]any{
		"providerAlias": model.ProviderAlias,
		"id":            model.ID,
		"type":          model.Type,
		"name":          model.Name,
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/api/models/custom", body, nil, true)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("add custom model %s http=%d body=%s", model.ID, status, truncate(raw, 200))
	}
	return nil
}

// DeleteCustomModel removes one dashboard custom model.
func (c *Client) DeleteCustomModel(ctx context.Context, providerAlias, id string) error {
	query := url.Values{}
	query.Set("providerAlias", providerAlias)
	query.Set("id", id)
	query.Set("type", "llm")
	status, raw, err := c.do(ctx, http.MethodDelete, "/api/models/custom?"+query.Encode(), nil, nil, true)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("delete custom model %s http=%d body=%s", id, status, truncate(raw, 200))
	}
	return nil
}

// ProviderOverrides returns the user override headers for a provider.
func (c *Client) ProviderOverrides(ctx context.Context, providerID string) (map[string]string, error) {
	path := "/api/providers/" + url.PathEscape(providerID) + "/overrides"
	status, raw, err := c.do(ctx, http.MethodGet, path, nil, nil, true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get overrides http=%d body=%s", status, truncate(raw, 200))
	}
	var out struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode overrides: %w", err)
	}
	if out.Headers == nil {
		out.Headers = map[string]string{}
	}
	return out.Headers, nil
}

// PutProviderOverrides replaces the override headers for one provider.
// 9Router keeps overrides for other providers untouched.
func (c *Client) PutProviderOverrides(ctx context.Context, providerID string, headers map[string]string) error {
	path := "/api/providers/" + url.PathEscape(providerID) + "/overrides"
	status, raw, err := c.do(ctx, http.MethodPut, path, map[string]any{"headers": headers}, nil, true)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("put overrides http=%d body=%s", status, truncate(raw, 200))
	}
	return nil
}

func liveSet(models []CustomModel) map[string]CustomModel {
	out := make(map[string]CustomModel, len(models))
	for _, model := range models {
		out[model.ID] = model
	}
	return out
}

// setHeader sets name case-insensitively. 9Router stores overrides as a plain
// JSON object, so writing a second casing of an existing header can leave two
// entries that race when the headers are applied. Reuse the user's key when
// one already exists.
func setHeader(headers map[string]string, name, value string) bool {
	for key := range headers {
		if strings.EqualFold(key, name) {
			if headers[key] == value {
				return false
			}
			headers[key] = value
			return true
		}
	}
	headers[name] = value
	return true
}

// SyncOpenCode reconciles the dashboard's OpenCode Free model rows and the
// built-in client header with the live upstream catalog. It only deletes custom
// models that a previous run of this program added, so user-added rows and
// 9Router's built-in passthrough models are never touched.
func SyncOpenCode(ctx context.Context, client *Client, cfg config.Config) SyncResult {
	res := SyncResult{}
	if cfg.RouterPassword == "" {
		res.Error = "ROUTER_PASSWORD is empty; model/header sync skipped"
		return res
	}
	loginCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := client.Login(loginCtx, cfg.RouterPassword); err != nil {
		res.Error = "dashboard login failed: " + err.Error()
		return res
	}

	live, err := fetchOpenCodeFreeModels(ctx, 30*time.Second)
	if err != nil {
		res.Error = "reading upstream catalog failed: " + err.Error()
		return res
	}
	res.LiveModels = len(live)
	liveByID := liveSet(live)

	previous := openCodeSyncState{}
	_ = state.ReadJSON(syncStatePath(cfg), &previous)
	previousSet := map[string]bool{}
	for _, id := range previous.Managed {
		previousSet[id] = true
	}

	custom, err := client.ListCustomModels(ctx)
	if err != nil {
		res.Error = "reading custom models failed: " + err.Error()
		return res
	}
	existing := map[string]bool{}
	for _, model := range custom {
		if model.ProviderAlias == openCodeProviderAlias && (model.Type == "" || model.Type == "llm") {
			existing[model.ID] = true
		}
	}

	managed := map[string]bool{}
	for _, model := range live {
		if existing[model.ID] {
			// Only ids this program added before are ours to delete later.
			// A row the user created under the same id stays user-owned.
			if previousSet[model.ID] {
				managed[model.ID] = true
			}
			continue
		}
		if err := client.AddCustomModel(ctx, model); err != nil {
			res.Error = strings.TrimSpace(res.Error + "; " + err.Error())
			continue
		}
		existing[model.ID] = true
		managed[model.ID] = true
		res.Added = append(res.Added, model.ID)
	}

	for id := range previousSet {
		if _, ok := liveByID[id]; ok {
			continue
		}
		if !existing[id] {
			continue
		}
		if err := client.DeleteCustomModel(ctx, openCodeProviderAlias, id); err != nil {
			res.Error = strings.TrimSpace(res.Error + "; " + err.Error())
			continue
		}
		delete(managed, id)
		res.Removed = append(res.Removed, id)
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)

	headers, err := client.ProviderOverrides(ctx, openCodeProviderID)
	if err != nil {
		res.Error = strings.TrimSpace(res.Error + "; " + err.Error())
	} else {
		if setHeader(headers, openCodeClientHeader, openCodeClientValue) {
			if err := client.PutProviderOverrides(ctx, openCodeProviderID, headers); err != nil {
				res.Error = strings.TrimSpace(res.Error + "; " + err.Error())
			} else {
				res.Headers = true
			}
		}
	}

	next := openCodeSyncState{
		Managed:        sortedKeys(managed),
		ManagedHeaders: []string{openCodeClientHeader},
		LastSync:       time.Now().Unix(),
		LastError:      res.Error,
	}
	if err := state.WriteJSON(syncStatePath(cfg), next, 0o600); err != nil {
		res.Error = strings.TrimSpace(res.Error + "; simpan state: " + err.Error())
	}
	return res
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, ok := range m {
		if ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
