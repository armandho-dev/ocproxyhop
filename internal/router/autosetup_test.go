package router

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/discovery"
	"ocproxyhop/internal/state"
)

func autosetupConfig(t *testing.T, base string) config.Config {
	t.Helper()
	dir := t.TempDir()
	return config.Config{
		StateDir:         dir,
		RouterBase:       base,
		RouterPassword:   "secret",
		RouterPort:       20128,
		ProxyUser:        "ocproxyhop",
		ProxyPass:        "proxy-secret",
		ProxyHost:        "proxy.internal",
		ProxyAlias:       "ocproxyhop",
		ProxyPort:        1080,
		PoolName:         "ocproxyhop",
		KeyName:          "ocproxyhop",
		StateFile:        filepath.Join(dir, "autosetup-state.json"),
		APIKeyFile:       filepath.Join(dir, "guard-api-key.json"),
		HealthTimeout:    2 * time.Second,
		HealthPoll:       10 * time.Millisecond,
		SmokeTimeout:     2 * time.Second,
		SkipSmoke:        true,
		AutosetupEnabled: true,
		DockerDiscovery:  false,
	}
}

func TestRunAutosetupHappyPath(t *testing.T) {
	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	cfg := autosetupConfig(t, srv.URL)

	code, st := RunAutosetup(context.Background(), cfg)
	if code != 0 {
		t.Fatalf("RunAutosetup code=%d status=%s error=%s", code, st.Status, st.Error)
	}
	if st.PoolID != "pool-1" {
		t.Fatalf("pool id = %q", st.PoolID)
	}
	wantURL := "http://ocproxyhop:proxy-secret@proxy.internal:1080"
	if st.ProxyURL != wantURL {
		t.Fatalf("proxy url = %q, want %q", st.ProxyURL, wantURL)
	}
	if st.Status != "ready" || st.SmokeVerdict != "skipped" {
		t.Fatalf("state = %+v", st)
	}
	if fake.lastPool.ProxyURL != wantURL || !fake.lastPool.StrictProxy || !fake.lastPool.IsActive {
		t.Fatalf("pool spec = %+v", fake.lastPool)
	}
	entry := fake.settings["opencode"].(map[string]any)
	if entry["proxyPoolId"] != "pool-1" {
		t.Fatalf("binding = %+v", fake.settings)
	}

	var saved AutosetupState
	if err := state.ReadJSON(cfg.StateFile, &saved); err != nil {
		t.Fatalf("state file: %v", err)
	}
	if saved.ProxyURL != wantURL || saved.Status != "ready" {
		t.Fatalf("saved state = %+v", saved)
	}
	var key SavedAPIKey
	if err := state.ReadJSON(cfg.APIKeyFile, &key); err != nil {
		t.Fatalf("key file: %v", err)
	}
	if key.Key != "sk-test" || key.Name != "ocproxyhop" {
		t.Fatalf("saved key = %+v", key)
	}
}

func TestRunAutosetupPoolTestFailureKeepsFailClosed(t *testing.T) {
	fake, srv := newFakeDashboard(t)
	defer srv.Close()
	fake.testOK = false
	cfg := autosetupConfig(t, srv.URL)

	code, st := RunAutosetup(context.Background(), cfg)
	if code == 0 {
		t.Fatalf("expected failure, got state %+v", st)
	}
	if st.Status != "pool_test_failed" {
		t.Fatalf("status = %q", st.Status)
	}
	if len(fake.pools) != 1 || !fake.pools[0].IsActive || !fake.pools[0].StrictProxy {
		t.Fatalf("pool not fail-closed/active: %+v", fake.pools)
	}
	entry := fake.settings["opencode"].(map[string]any)
	if entry["proxyPoolId"] != "pool-1" {
		t.Fatalf("binding lost: %+v", fake.settings)
	}
}

func TestRedactURL(t *testing.T) {
	got := RedactURL("http://user:secret@proxy.internal:1080")
	if got != "http://redacted@proxy.internal:1080" {
		t.Fatalf("redacted = %q", got)
	}
	if got := RedactURL("not a url"); got != "not a url" {
		t.Fatalf("non-url = %q", got)
	}
}

func TestBuildProxyCandidatesPrecedence(t *testing.T) {
	cfg := config.Config{
		ProxyUser:  "u",
		ProxyPass:  "p",
		ProxyPort:  1080,
		ProxyAlias: "ocproxyhop",
	}
	cfg.ProxyURLOverride = "http://override:1"
	got := buildProxyCandidates(cfg, nil)
	if len(got) != 1 || got[0].URL != "http://override:1" {
		t.Fatalf("override candidates = %+v", got)
	}

	cfg.ProxyURLOverride = ""
	cfg.ProxyHost = "fixed"
	got = buildProxyCandidates(cfg, nil)
	if len(got) != 1 || got[0].URL != "http://u:p@fixed:1080" {
		t.Fatalf("fixed candidates = %+v", got)
	}

	cfg.ProxyHost = ""
	got = buildProxyCandidates(cfg, nil)
	if len(got) < 2 {
		t.Fatalf("auto candidates too short: %+v", got)
	}
	if got[0].Host != "ocproxyhop" {
		t.Fatalf("first auto host = %q", got[0].Host)
	}
}

func TestBuildProxyCandidatesSkipsUnverifiedAliasOnSharedNetwork(t *testing.T) {
	cfg := config.Config{
		ProxyUser:  "u",
		ProxyPass:  "p",
		ProxyPort:  1080,
		ProxyAlias: "ocproxyhop",
	}
	// Discovery attached us, but the alias was taken by another container,
	// so ProxyHosts starts with the container name, not the alias.
	info := &discovery.Info{
		SharedNetworks: []string{"router-net"},
		ProxyHosts:     []string{"ocproxyhop-proxy-1", "172.18.0.5", "host.docker.internal"},
	}
	got := buildProxyCandidates(cfg, info)
	if len(got) == 0 || got[0].Host != "ocproxyhop-proxy-1" {
		t.Fatalf("candidates = %+v", got)
	}
	for _, c := range got {
		if c.Host == cfg.ProxyAlias {
			t.Fatalf("unverified alias advertised: %+v", got)
		}
	}

	// Alias verified on the shared network: it stays first.
	info.ProxyHosts = []string{"ocproxyhop", "ocproxyhop-proxy-1", "172.18.0.5"}
	got = buildProxyCandidates(cfg, info)
	if len(got) == 0 || got[0].Host != cfg.ProxyAlias {
		t.Fatalf("verified alias candidates = %+v", got)
	}
}
