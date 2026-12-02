package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/state"
)

func upstreamModels(t *testing.T, ids ...string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(openCodeClientHeader); got != openCodeClientValue {
			t.Errorf("%s = %q", openCodeClientHeader, got)
		}
		if got := r.Header.Get("User-Agent"); got != openCodeUserAgent {
			t.Errorf("User-Agent = %q", got)
		}
		data := make([]map[string]string, 0, len(ids))
		for _, id := range ids {
			data = append(data, map[string]string{"id": id, "name": id})
		}
		writeJSON(w, 200, map[string]any{"data": data})
	}))
}

func syncConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		StateDir:       t.TempDir(),
		RouterPassword: "secret",
	}
}

func customIDs(models []CustomModel) []string {
	out := make([]string, 0, len(models))
	for _, model := range models {
		out = append(out, model.ID)
	}
	sort.Strings(out)
	return out
}

func TestSyncOpenCodeAddsLiveAndPreservesUserRows(t *testing.T) {
	upstream := upstreamModels(t, "big-pickle", "new-free",
		"deepseek-v4-flash-free", "paid-model")
	defer upstream.Close()
	oldEndpoint := openCodeModelsEndpoint
	openCodeModelsEndpoint = upstream.URL
	defer func() { openCodeModelsEndpoint = oldEndpoint }()

	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.customModels = []CustomModel{
		{ProviderAlias: "oc", ID: "old-free", Type: "llm"},
		{ProviderAlias: "oc", ID: "user-model", Type: "llm"},
	}
	fake.overrides = map[string]string{"X-Keep": "1"}

	cfg := syncConfig(t)
	if err := state.WriteJSON(syncStatePath(cfg), openCodeSyncState{
		Managed: []string{"old-free"},
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	client := NewClient(srv.URL, 5*time.Second)
	res := SyncOpenCode(context.Background(), client, cfg)
	if res.Error != "" {
		t.Fatalf("sync error: %s", res.Error)
	}
	if res.LiveModels != 2 {
		t.Fatalf("live models = %d", res.LiveModels)
	}
	if want := []string{"big-pickle", "new-free"}; !reflect.DeepEqual(res.Added, want) {
		t.Fatalf("added = %v, want %v", res.Added, want)
	}
	if want := []string{"old-free"}; !reflect.DeepEqual(res.Removed, want) {
		t.Fatalf("removed = %v, want %v", res.Removed, want)
	}
	if !res.Headers {
		t.Fatal("header was not updated")
	}

	if got, want := customIDs(fake.customModels),
		[]string{"big-pickle", "new-free", "user-model"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("custom models = %v, want %v", got, want)
	}
	if fake.overrides["X-Keep"] != "1" ||
		fake.overrides[openCodeClientHeader] != openCodeClientValue {
		t.Fatalf("overrides = %v", fake.overrides)
	}

	var saved openCodeSyncState
	if err := state.ReadJSON(syncStatePath(cfg), &saved); err != nil {
		t.Fatal(err)
	}
	if want := []string{"big-pickle", "new-free"}; !reflect.DeepEqual(saved.Managed, want) {
		t.Fatalf("managed = %v, want %v", saved.Managed, want)
	}

	// Second run is idempotent: no duplicate rows, no new changes.
	res = SyncOpenCode(context.Background(), client, cfg)
	if res.Error != "" {
		t.Fatalf("second sync error: %s", res.Error)
	}
	if len(res.Added) != 0 || len(res.Removed) != 0 || res.Headers {
		t.Fatalf("second sync changed = %+v", res)
	}
	if len(fake.customModels) != 3 {
		t.Fatalf("duplicate custom rows: %v", customIDs(fake.customModels))
	}
}

func TestSyncOpenCodeDoesNotDeleteUserRows(t *testing.T) {
	upstream := upstreamModels(t, "live-free")
	defer upstream.Close()
	oldEndpoint := openCodeModelsEndpoint
	openCodeModelsEndpoint = upstream.URL
	defer func() { openCodeModelsEndpoint = oldEndpoint }()

	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.customModels = []CustomModel{
		{ProviderAlias: "oc", ID: "live-free", Type: "llm"},
		{ProviderAlias: "oc", ID: "user-own", Type: "llm"},
	}

	cfg := syncConfig(t)
	// A stale managed entry that no longer exists must not crash the sync.
	if err := state.WriteJSON(syncStatePath(cfg), openCodeSyncState{
		Managed: []string{"gone-free"},
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	res := SyncOpenCode(context.Background(), NewClient(srv.URL, 5*time.Second), cfg)
	if res.Error != "" {
		t.Fatalf("sync error: %s", res.Error)
	}
	if len(res.Added) != 0 || len(res.Removed) != 0 {
		t.Fatalf("sync changed = %+v", res)
	}
	if got, want := customIDs(fake.customModels),
		[]string{"live-free", "user-own"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("custom models = %v, want %v", got, want)
	}
}

func TestSyncOpenCodeNormalizesHeaderCase(t *testing.T) {
	upstream := upstreamModels(t, "big-pickle")
	defer upstream.Close()
	oldEndpoint := openCodeModelsEndpoint
	openCodeModelsEndpoint = upstream.URL
	defer func() { openCodeModelsEndpoint = oldEndpoint }()

	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.overrides = map[string]string{
		"X-OpenCode-Client": "wrong",
		"X-Keep":            "1",
	}

	res := SyncOpenCode(context.Background(), NewClient(srv.URL, 5*time.Second), syncConfig(t))
	if res.Error != "" {
		t.Fatalf("sync error: %s", res.Error)
	}
	if !res.Headers {
		t.Fatal("header was not updated")
	}
	if _, ok := fake.overrides[openCodeClientHeader]; ok {
		t.Fatalf("duplicate lowercase header: %v", fake.overrides)
	}
	if got := fake.overrides["X-OpenCode-Client"]; got != openCodeClientValue {
		t.Fatalf("X-OpenCode-Client = %q", got)
	}
	if fake.overrides["X-Keep"] != "1" {
		t.Fatalf("X-Keep lost: %v", fake.overrides)
	}
}

func TestSyncOpenCodeDoesNotDeleteWhenLiveListIsEmpty(t *testing.T) {
	upstream := upstreamModels(t, "paid-model")
	defer upstream.Close()
	oldEndpoint := openCodeModelsEndpoint
	openCodeModelsEndpoint = upstream.URL
	defer func() { openCodeModelsEndpoint = oldEndpoint }()

	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.customModels = []CustomModel{
		{ProviderAlias: "oc", ID: "old-free", Type: "llm"},
	}

	cfg := syncConfig(t)
	if err := state.WriteJSON(syncStatePath(cfg), openCodeSyncState{
		Managed: []string{"old-free"},
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	res := SyncOpenCode(context.Background(), NewClient(srv.URL, 5*time.Second), cfg)
	if res.Error == "" {
		t.Fatal("expected an empty-catalog error")
	}
	if got, want := customIDs(fake.customModels), []string{"old-free"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("custom models = %v, want %v", got, want)
	}
}

func TestSyncOpenCodeRequiresRouterPassword(t *testing.T) {
	res := SyncOpenCode(context.Background(), NewClient("http://127.0.0.1:1", time.Second),
		config.Config{StateDir: t.TempDir()})
	if res.Error == "" {
		t.Fatal("expected an error without ROUTER_PASSWORD")
	}
}

func TestFetchOpenCodeModelsFiltersWithoutDecodingNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"id": "big-pickle"},
				{"id": "x-free", "name": "X Free"},
				{"id": "deepseek-v4-flash-free"},
				{"id": "paid"},
			},
		})
	}))
	defer srv.Close()
	oldEndpoint := openCodeModelsEndpoint
	openCodeModelsEndpoint = srv.URL
	defer func() { openCodeModelsEndpoint = oldEndpoint }()

	models, err := fetchOpenCodeFreeModels(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"big-pickle", "x-free"}; !reflect.DeepEqual(customIDs(models), want) {
		t.Fatalf("models = %v, want %v", customIDs(models), want)
	}
	if models[1].Name != "X Free" || models[0].ProviderAlias != "oc" {
		t.Fatalf("models = %+v", models)
	}
}
