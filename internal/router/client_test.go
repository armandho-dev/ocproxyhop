package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDashboard struct {
	mu            sync.Mutex
	pools         []Pool
	settings      map[string]any
	keys          []APIKeyRecord
	customModels  []CustomModel
	overrides     map[string]string
	testOK        bool
	tests         int
	lastPool      PoolSpec
	observability bool
	maxRecords    int
	maxJSONSize   int
}

func newFakeDashboard(t *testing.T) (*fakeDashboard, *httptest.Server) {
	t.Helper()
	f := &fakeDashboard{
		settings:  map[string]any{},
		overrides: map[string]string{},
		testOK:    true,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"version": "test-1"})
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["password"] != "secret" {
			writeJSON(w, 401, map[string]any{"success": false})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
		writeJSON(w, 200, map[string]any{"success": true})
	})
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("session")
			if err != nil || c.Value != "ok" {
				writeJSON(w, 401, map[string]any{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/api/proxy-pools", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"proxyPools": f.pools})
		case http.MethodPost:
			var spec PoolSpec
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			f.lastPool = spec
			pool := Pool{ID: fmt.Sprintf("pool-%d", len(f.pools)+1), Name: spec.Name, Type: spec.Type, ProxyURL: spec.ProxyURL,
				NoProxy: spec.NoProxy, IsActive: spec.IsActive, StrictProxy: spec.StrictProxy}
			f.pools = append(f.pools, pool)
			writeJSON(w, 201, map[string]any{"proxyPool": pool})
		default:
			w.WriteHeader(405)
		}
	}))
	mux.HandleFunc("/api/proxy-pools/", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		rest := strings.TrimPrefix(r.URL.Path, "/api/proxy-pools/")
		isTest := strings.HasSuffix(rest, "/test")
		id := strings.TrimSuffix(rest, "/test")
		if id == "" {
			w.WriteHeader(404)
			return
		}
		if r.Method == http.MethodPost && isTest {
			f.tests++
			ok := f.testOK
			for i := range f.pools {
				if f.pools[i].ID == id {
					f.pools[i].IsActive = ok
				}
			}
			writeJSON(w, 200, TestResult{OK: ok, Status: 200, StatusText: "OK"})
			return
		}
		if r.Method == http.MethodPut {
			var spec PoolSpec
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			f.lastPool = spec
			for i := range f.pools {
				if f.pools[i].ID == id {
					f.pools[i].Name = spec.Name
					f.pools[i].Type = spec.Type
					f.pools[i].ProxyURL = spec.ProxyURL
					f.pools[i].NoProxy = spec.NoProxy
					f.pools[i].IsActive = spec.IsActive
					f.pools[i].StrictProxy = spec.StrictProxy
				}
			}
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		w.WriteHeader(405)
	}))
	mux.HandleFunc("/api/settings", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{
				"providerStrategies":       f.settings,
				"enableObservability":      f.observability,
				"observabilityMaxRecords":  f.maxRecords,
				"observabilityMaxJsonSize": f.maxJSONSize,
			})
		case http.MethodPatch:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			if strategies, ok := body["providerStrategies"].(map[string]any); ok {
				f.settings = strategies
			}
			if v, ok := body["enableObservability"].(bool); ok {
				f.observability = v
			}
			if v, ok := body["observabilityMaxRecords"].(float64); ok {
				f.maxRecords = int(v)
			}
			if v, ok := body["observabilityMaxJsonSize"].(float64); ok {
				f.maxJSONSize = int(v)
			}
			writeJSON(w, 200, map[string]any{"ok": true})
		default:
			w.WriteHeader(405)
		}
	}))
	mux.HandleFunc("/api/keys", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"keys": f.keys})
		case http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			rec := APIKeyRecord{ID: "key-1", Name: body["name"], Key: "sk-test"}
			f.keys = append(f.keys, rec)
			writeJSON(w, 201, rec)
		default:
			w.WriteHeader(405)
		}
	}))
	mux.HandleFunc("/api/models/custom", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"models": f.customModels})
		case http.MethodPost:
			var model CustomModel
			if err := json.NewDecoder(r.Body).Decode(&model); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			for _, existing := range f.customModels {
				if existing.ProviderAlias == model.ProviderAlias && existing.ID == model.ID {
					writeJSON(w, 200, map[string]any{"success": true})
					return
				}
			}
			f.customModels = append(f.customModels, model)
			writeJSON(w, 200, map[string]any{"success": true})
		case http.MethodDelete:
			q := r.URL.Query()
			kept := f.customModels[:0]
			for _, model := range f.customModels {
				if model.ProviderAlias == q.Get("providerAlias") && model.ID == q.Get("id") {
					continue
				}
				kept = append(kept, model)
			}
			f.customModels = kept
			writeJSON(w, 200, map[string]any{"success": true})
		default:
			w.WriteHeader(405)
		}
	}))
	mux.HandleFunc("/api/providers/opencode/overrides", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"headers": f.overrides})
		case http.MethodPut:
			var body struct {
				Headers map[string]string `json:"headers"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
			f.overrides = body.Headers
			writeJSON(w, 200, map[string]any{"headers": f.overrides})
		default:
			w.WriteHeader(405)
		}
	}))
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			writeJSON(w, 401, map[string]any{"error": "unauthorized"})
			return
		}
		writeJSON(w, 200, map[string]any{"data": []map[string]string{{"id": "oc/test-free"}}})
	})
	return f, httptest.NewServer(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestLoginAndHealth(t *testing.T) {
	_, srv := newFakeDashboard(t)
	defer srv.Close()
	c := NewClient(srv.URL, 5*time.Second)
	ctx := context.Background()
	if ok, err := c.Health(ctx); err != nil || !ok {
		t.Fatalf("Health = %v, %v", ok, err)
	}
	if err := c.Login(ctx, "wrong"); err == nil {
		t.Fatal("Login with wrong password succeeded")
	}
	if err := c.Login(ctx, "secret"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if v := c.Version(ctx); v != "test-1" {
		t.Fatalf("Version = %q", v)
	}
}

func TestPoolLifecycleAndBind(t *testing.T) {
	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	c := NewClient(srv.URL, 5*time.Second)
	ctx := context.Background()
	if err := c.Login(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	spec := PoolSpec{Name: "ocproxyhop", Type: "http", ProxyURL: "http://u:p@proxy:1080",
		NoProxy: "localhost", IsActive: true, StrictProxy: true}
	id, err := c.CreatePool(ctx, spec)
	if err != nil || id != "pool-1" {
		t.Fatalf("CreatePool = %q, %v", id, err)
	}
	spec.ProxyURL = "http://u:p@other:1080"
	if err := c.UpdatePool(ctx, id, spec); err != nil {
		t.Fatal(err)
	}
	pools, err := c.ListPools(ctx)
	if err != nil || len(pools) != 1 || pools[0].ProxyURL != spec.ProxyURL {
		t.Fatalf("ListPools = %+v, %v", pools, err)
	}
	if err := c.BindProviderPool(ctx, "opencode", id); err != nil {
		t.Fatal(err)
	}
	strategies, _ := fake.settings["opencode"].(map[string]any)
	if strategies["proxyPoolId"] != id {
		t.Fatalf("binding = %+v", fake.settings)
	}
	if _, exists := strategies["rotateStrategy"]; exists {
		t.Fatalf("rotateStrategy not removed: %+v", strategies)
	}
	res, err := c.TestPool(ctx, id)
	if err != nil || !res.OK || fake.tests != 1 {
		t.Fatalf("TestPool = %+v, %v, calls=%d", res, err, fake.tests)
	}
}

func TestBindRejectsRotateStrategy(t *testing.T) {
	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.settings = map[string]any{"opencode": map[string]any{
		"proxyPoolId":    "old",
		"rotateStrategy": "round-robin",
	}}
	c := NewClient(srv.URL, 5*time.Second)
	ctx := context.Background()
	if err := c.Login(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := c.BindProviderPool(ctx, "opencode", "new"); err != nil {
		t.Fatal(err)
	}
	entry := fake.settings["opencode"].(map[string]any)
	if entry["proxyPoolId"] != "new" {
		t.Fatalf("proxyPoolId = %v", entry["proxyPoolId"])
	}
	if _, ok := entry["rotateStrategy"]; ok {
		t.Fatalf("rotateStrategy survived: %+v", entry)
	}
}

func TestKeyValueShapes(t *testing.T) {
	cases := []struct {
		rec  APIKeyRecord
		want string
	}{
		{APIKeyRecord{Key: "a"}, "a"},
		{APIKeyRecord{APIKey: "b"}, "b"},
		{APIKeyRecord{APIKeyRecord: map[string]any{"key": "c"}}, "c"},
		{APIKeyRecord{APIKeyRecord: map[string]any{"apiKey": "d"}}, "d"},
	}
	for _, tc := range cases {
		if got := tc.rec.KeyValue(); got != tc.want {
			t.Errorf("KeyValue(%+v) = %q, want %q", tc.rec, got, tc.want)
		}
	}
}
