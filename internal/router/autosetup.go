package router

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/discovery"
	"ocproxyhop/internal/state"
)

const defaultNoProxy = "localhost,127.0.0.1,.internal"

// Candidate is one proxy URL the autosetup will offer to 9Router.
type Candidate struct {
	Host   string
	URL    string
	Source string
	Scheme string
}

// RunAutosetup executes one setup round. It never panics: every failure is
// recorded in autosetup-state.json so the supervisor can retry.
func RunAutosetup(ctx context.Context, cfg config.Config) (int, AutosetupState) {
	st := AutosetupState{
		APIKeyFile:  cfg.APIKeyFile,
		Status:      "running",
		ProxyScheme: "http",
	}
	fail := func(status string, err error) (int, AutosetupState) {
		st.Status = status
		st.Error = err.Error()
		log.Printf("[autosetup] ERROR (%s): %v", status, err)
		writeState(cfg, st)
		return 1, st
	}

	info := discovery.Discover(ctx, cfg)
	for _, note := range info.Notes {
		log.Printf("[autosetup] discovery: %s", note)
	}
	routerBase := chooseRouterBase(ctx, cfg, info)
	st.RouterBase = routerBase
	log.Printf("[autosetup] 9Router base: %s", routerBase)

	client := NewClient(routerBase, 60*time.Second)
	log.Printf("[autosetup] waiting for 9Router health ...")
	if err := waitHealth(ctx, client, cfg); err != nil {
		return fail("router_unhealthy", err)
	}
	st.RouterVersion = client.Version(ctx)
	log.Printf("[autosetup] 9Router healthy (version %s)", st.RouterVersion)

	log.Printf("[autosetup] dashboard login ...")
	if cfg.RouterPassword == "" {
		return fail("login_failed", errors.New(
			"ROUTER_PASSWORD is empty; auto-setup cannot log in to the 9Router dashboard. Set ROUTER_PASSWORD in env/.env and restart the container"))
	}
	lowerPassword := strings.ToLower(cfg.RouterPassword)
	for _, marker := range []string{"changeme", "placeholder"} {
		if strings.Contains(lowerPassword, marker) {
			return fail("login_failed", errors.New(
				"ROUTER_PASSWORD is still a placeholder; set the real 9Router dashboard password and restart the container"))
		}
	}
	if err := client.Login(ctx, cfg.RouterPassword); err != nil {
		if errors.Is(err, ErrMustChangePassword) {
			return fail("must_change_password", err)
		}
		return fail("login_failed", err)
	}
	log.Printf("[autosetup] login OK")

	if cfg.UserWallDetection {
		if err := client.EnableUserWallDetection(ctx); err != nil {
			log.Printf("[autosetup] WARNING: cannot enable request-details observability: %v (a user 429 will not trigger an immediate reroll; periodic probes still rotate)", err)
		} else {
			log.Printf("[autosetup] user-wall detection enabled (request-details observability)")
		}
	}

	pools, err := client.ListPools(ctx)
	if err != nil {
		return fail("pool_failed", fmt.Errorf("list proxy pools: %w", err))
	}
	var livePool *Pool
	for i := range pools {
		if pools[i].Name == cfg.PoolName {
			livePool = &pools[i]
			break
		}
	}

	candidates := buildProxyCandidates(cfg, info)
	// A previous deployment may already have a working pool URL. Test it
	// first: discovery can fail after a recreate (for example a changed
	// Docker socket GID), but 9Router may still resolve the old host.
	if livePool != nil && cfg.ProxyHost == "" && cfg.ProxyURLOverride == "" {
		if existing, ok := candidateFromPoolURL(cfg, livePool.ProxyURL); ok {
			candidates = prependCandidate(existing, candidates)
		}
	}
	for _, c := range candidates {
		st.ProxyCandidates = append(st.ProxyCandidates, c.URL)
	}
	if len(candidates) == 0 {
		return fail("pool_failed", errors.New("no proxy URL candidates"))
	}

	var chosen Candidate
	var poolID string
	var lastErr error

	tryCandidate := func(c Candidate) bool {
		log.Printf("[autosetup] trying proxy URL %s (%s)", RedactURL(c.URL), c.Source)
		id, changed, err := upsertPool(ctx, client, cfg, c.URL)
		if err != nil {
			lastErr = err
			log.Printf("[autosetup] upsert failed: %v", err)
			return false
		}
		if err := client.BindProviderPool(ctx, "opencode", id); err != nil {
			lastErr = err
			log.Printf("[autosetup] bind failed: %v", err)
			return false
		}
		result, err := client.TestPool(ctx, id)
		if err != nil {
			lastErr = err
			log.Printf("[autosetup] test request failed: %v", err)
			return false
		}
		log.Printf("[autosetup] test %s: ok=%v status=%d elapsed=%dms error=%q",
			c.Host, result.OK, result.Status, result.ElapsedMS, result.Error)
		if result.OK {
			chosen = c
			poolID = id
			st.PoolID = id
			st.PoolURLChanged = changed
			st.ProxyURL = c.URL
			st.ProxyHost = c.Host
			st.ProxyScheme = c.Scheme
			if st.ProxyScheme == "" {
				st.ProxyScheme = "http"
			}
			return true
		}
		lastErr = fmt.Errorf("pool test failed for %s: status=%d error=%s", c.Host, result.Status, result.Error)
		return false
	}

	for _, c := range candidates {
		if tryCandidate(c) {
			break
		}
	}

	if chosen.URL == "" {
		// Keep the pool active + strict + bound. Prefer the URL that was
		// already configured: a transient discovery failure must not replace
		// a working pool with an untested guess. A failed test deactivates
		// the pool; strictProxy + active means fail-closed 502, not a
		// direct-IP leak.
		keep := candidates[0]
		if livePool != nil {
			if existing, ok := candidateFromPoolURL(cfg, livePool.ProxyURL); ok {
				keep = existing
			}
		}
		id, _, err := upsertPool(ctx, client, cfg, keep.URL)
		if err != nil {
			lastErr = errors.Join(lastErr, fmt.Errorf("restore pool: %w", err))
		} else if id != "" {
			_ = client.BindProviderPool(ctx, "opencode", id)
			_ = reactivatePool(ctx, client, cfg, id, keep.URL)
			st.PoolID = id
			st.ProxyURL = keep.URL
			st.ProxyHost = keep.Host
			st.ProxyScheme = keep.Scheme
			if st.ProxyScheme == "" {
				st.ProxyScheme = "http"
			}
		}
		if lastErr == nil {
			lastErr = errors.New("all proxy URL candidates failed")
		}
		err = fmt.Errorf(
			"pool test failed for every candidate (%d). The pool is kept active+strict+bound (%s) so it fails closed instead of going direct. Last error: %w",
			len(st.ProxyCandidates), RedactURL(keep.URL), lastErr)
		if len(info.Notes) > 0 {
			err = fmt.Errorf("%w. Discovery: %s", err, strings.Join(info.Notes, "; "))
		}
		return fail("pool_test_failed", err)
	}

	if err := verifyPool(ctx, client, poolID); err != nil {
		return fail("pool_failed", err)
	}
	log.Printf("[autosetup] pool %s active, strictProxy=true, URL=%s", poolID, RedactURL(chosen.URL))

	key, keyName, keySource, err := ensureAPIKey(ctx, client, cfg)
	if err != nil {
		return fail("key_failed", err)
	}
	st.KeyName = keyName
	st.KeySource = keySource

	if cfg.SkipSmoke {
		st.SmokeVerdict = "skipped"
		st.Status = "ready"
		log.Printf("[autosetup] smoke skipped (SKIP_SMOKE=1)")
	} else {
		verdict := smoke(ctx, client, cfg, key)
		st.SmokeVerdict = verdict
		if verdict == "auth" {
			return fail("key_failed", errors.New("smoke rejected the guard API key (401/403); pool+bind are ready but the key must be fixed"))
		}
		if verdict == "ok" || verdict == "limit" {
			st.Status = "ready"
		} else {
			st.Status = verdict
		}
	}

	log.Printf("[autosetup] done: pool=%s key=%s smoke=%s status=%s", poolID, keyName, st.SmokeVerdict, st.Status)
	writeState(cfg, st)
	return 0, st
}

func writeState(cfg config.Config, st AutosetupState) {
	st.UpdatedAt = time.Now().Unix()
	// 0600: ProxyURL and ProxyCandidates embed the proxy password.
	if err := state.WriteJSON(cfg.StateFile, st, 0o600); err != nil {
		log.Printf("[autosetup] WARNING: cannot write state %s: %v", cfg.StateFile, err)
	}
}

// RedactURL removes credentials from a proxy URL before it is logged or
// printed. The password must never end up in container logs or a
// world-readable file.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("redacted")
	return u.String()
}

func waitHealth(ctx context.Context, client *Client, cfg config.Config) error {
	deadline := time.Now().Add(cfg.HealthTimeout)
	var last error
	for {
		checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ok, err := client.Health(checkCtx)
		cancel()
		if err == nil && ok {
			return nil
		}
		if err != nil {
			last = err
		} else {
			last = errors.New("health returned ok=false")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("9Router unhealthy at %s after %s: %w", client.Base, cfg.HealthTimeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(cfg.HealthPoll):
		}
	}
}

// chooseRouterBase probes discovery candidates from this container. The first
// reachable /api/health wins; if none respond, the explicit or most likely
// candidate is returned so the caller can keep retrying and log useful data.
func chooseRouterBase(ctx context.Context, cfg config.Config, info *discovery.Info) string {
	var candidates []string
	if cfg.RouterBase != "" {
		candidates = append(candidates, cfg.RouterBase)
	}
	for _, host := range info.RouterHosts {
		candidates = append(candidates, normalizeRouterURL(host, cfg.RouterPort))
	}
	if cfg.RouterContainer != "" {
		candidates = append(candidates, normalizeRouterURL(cfg.RouterContainer, cfg.RouterPort))
	}
	candidates = append(candidates,
		normalizeRouterURL("9router", cfg.RouterPort),
		normalizeRouterURL("host.docker.internal", cfg.RouterPort),
		normalizeRouterURL("127.0.0.1", cfg.RouterPort),
	)
	candidates = dedupe(candidates)

	for _, base := range candidates {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		client := NewClient(base, 3*time.Second)
		ok, err := client.Health(probeCtx)
		cancel()
		if err == nil && ok {
			return base
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return normalizeRouterURL("9router", cfg.RouterPort)
}

func normalizeRouterURL(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
		return strings.TrimRight(host, "/")
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return "http://" + strings.TrimRight(host, "/")
}

func buildProxyCandidates(cfg config.Config, info *discovery.Info) []Candidate {
	if cfg.ProxyURLOverride != "" {
		scheme := "http"
		if strings.HasPrefix(strings.ToLower(cfg.ProxyURLOverride), "socks5://") {
			scheme = "socks5"
		}
		return []Candidate{{Host: "override", URL: cfg.ProxyURLOverride, Source: "PROXY_URL", Scheme: scheme}}
	}
	if cfg.ProxyHost != "" {
		return []Candidate{{Host: cfg.ProxyHost, URL: cfg.ProxyURL(cfg.ProxyHost), Source: "PROXY_HOST", Scheme: "http"}}
	}
	var hosts []string
	if info != nil {
		hosts = append(hosts, info.ProxyHosts...)
	}
	// When discovery attached us to 9Router's network, ProxyHosts already
	// holds the verified names/IPs (and host.docker.internal). Do not add
	// the alias blindly: if another container owns it, advertising it only
	// sends 9Router's pool test to the wrong container.
	if info == nil || len(info.SharedNetworks) == 0 {
		hosts = append(hosts, cfg.ProxyAlias, "ocproxyhop", "host.docker.internal")
	}
	// When the Docker socket is unavailable, 9Router's own bridge gateway is
	// the most likely route to the published port, but discovery cannot read
	// it. Try the common Docker bridge gateways as a last resort.
	if cfg.DockerDiscovery && info != nil && !info.DockerAvailable {
		for i := 17; i <= 31; i++ {
			hosts = append(hosts, fmt.Sprintf("172.%d.0.1", i))
		}
	}
	hosts = dedupe(hosts)

	seen := map[string]bool{}
	var out []Candidate
	for _, host := range hosts {
		u := cfg.ProxyURL(host)
		if seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, Candidate{Host: host, URL: u, Source: "auto", Scheme: "http"})
	}
	return out
}

// candidateFromPoolURL rebuilds a pool candidate from an existing URL with
// the current credentials and port. The URL itself may contain a password
// from an older state volume; the host is the useful part.
func candidateFromPoolURL(cfg config.Config, raw string) (Candidate, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return Candidate{}, false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return Candidate{}, false
	}
	host := u.Hostname()
	return Candidate{Host: host, URL: cfg.ProxyURL(host), Source: "existing pool", Scheme: "http"}, true
}

func prependCandidate(c Candidate, list []Candidate) []Candidate {
	for _, existing := range list {
		if existing.URL == c.URL {
			return list
		}
	}
	return append([]Candidate{c}, list...)
}

func upsertPool(ctx context.Context, client *Client, cfg config.Config, proxyURL string) (string, bool, error) {
	spec := PoolSpec{
		Name:        cfg.PoolName,
		Type:        "http",
		ProxyURL:    proxyURL,
		NoProxy:     defaultNoProxy,
		IsActive:    true,
		StrictProxy: true,
	}
	pools, err := client.ListPools(ctx)
	if err != nil {
		return "", false, err
	}
	for _, p := range pools {
		if p.Name != cfg.PoolName {
			continue
		}
		changed := p.ProxyURL != proxyURL
		if err := client.UpdatePool(ctx, p.ID, spec); err != nil {
			return "", false, err
		}
		return p.ID, changed, nil
	}
	id, err := client.CreatePool(ctx, spec)
	if err != nil {
		return "", false, err
	}
	return id, false, nil
}

func reactivatePool(ctx context.Context, client *Client, cfg config.Config, id, proxyURL string) error {
	return client.UpdatePool(ctx, id, PoolSpec{
		Name:        cfg.PoolName,
		Type:        "http",
		ProxyURL:    proxyURL,
		NoProxy:     defaultNoProxy,
		IsActive:    true,
		StrictProxy: true,
	})
}

func verifyPool(ctx context.Context, client *Client, id string) error {
	pools, err := client.ListPools(ctx)
	if err != nil {
		return err
	}
	for _, p := range pools {
		if p.ID != id {
			continue
		}
		if !p.IsActive {
			return fmt.Errorf("pool %s is not active after setup", id)
		}
		if !p.StrictProxy {
			return fmt.Errorf("pool %s strictProxy is not true", id)
		}
		return nil
	}
	return fmt.Errorf("pool %s disappeared after setup", id)
}

func ensureAPIKey(ctx context.Context, client *Client, cfg config.Config) (string, string, string, error) {
	keys, err := client.ListKeys(ctx)
	if err != nil {
		return "", "", "", err
	}
	byName := make(map[string]APIKeyRecord, len(keys))
	for _, k := range keys {
		byName[k.Name] = k
	}

	if cfg.PresetAPIKey != "" {
		switch client.ValidateAPIKey(ctx, cfg.PresetAPIKey) {
		case "valid":
			name := cfg.KeyName
			for _, k := range keys {
				if k.KeyValue() == cfg.PresetAPIKey {
					name = k.Name
					break
				}
			}
			saveAPIKey(cfg, name, cfg.PresetAPIKey, "")
			log.Printf("[autosetup] NINE_ROUTER_API_KEY from env is valid; using it for guard")
			return cfg.PresetAPIKey, name, "env", nil
		default:
			log.Printf("[autosetup] WARNING: NINE_ROUTER_API_KEY from env is not valid; falling back to managed key")
		}
	}

	saved, _ := loadAPIKey(cfg)
	if saved != nil {
		if entry, ok := byName[saved.Name]; ok {
			if listed := entry.KeyValue(); listed != "" {
				if listed != saved.Key {
					saveAPIKey(cfg, saved.Name, listed, entry.KeyID())
				}
				log.Printf("[autosetup] API key %q reused from list", saved.Name)
				return listed, saved.Name, "list", nil
			}
			if client.ValidateAPIKey(ctx, saved.Key) != "invalid" {
				log.Printf("[autosetup] API key %q reused from state file", saved.Name)
				return saved.Key, saved.Name, "state_file", nil
			}
			log.Printf("[autosetup] WARNING: saved key %q was rejected; creating a replacement", saved.Name)
			saved = nil
		}
	}

	if base, ok := byName[cfg.KeyName]; ok && base.KeyValue() != "" {
		key := base.KeyValue()
		saveAPIKey(cfg, cfg.KeyName, key, base.KeyID())
		log.Printf("[autosetup] API key %q already exists; reusing it", cfg.KeyName)
		return key, cfg.KeyName, "list", nil
	}

	name := cfg.KeyName
	if _, exists := byName[cfg.KeyName]; exists {
		name = ""
		for n := 2; n < 100; n++ {
			candidate := fmt.Sprintf("%s-%d", cfg.KeyName, n)
			if _, taken := byName[candidate]; !taken {
				name = candidate
				break
			}
		}
		if name == "" {
			return "", "", "", fmt.Errorf("no free key name %s-2..99; delete an old ocproxyhop key in the 9Router dashboard", cfg.KeyName)
		}
		log.Printf("[autosetup] key %q exists but its secret is not readable; creating %q", cfg.KeyName, name)
	}
	record, err := client.CreateKey(ctx, name)
	if err != nil {
		return "", "", "", err
	}
	// 9Router versions that wrap the record in apiKeyRecord may not echo
	// the name; the name we requested is the authoritative one for state.
	saveAPIKey(cfg, name, record.KeyValue(), record.KeyID())
	log.Printf("[autosetup] created API key %q and saved it to %s (0600)", name, cfg.APIKeyFile)
	return record.KeyValue(), name, "created", nil
}

func saveAPIKey(cfg config.Config, name, key, id string) {
	_ = state.WriteJSON(cfg.APIKeyFile, SavedAPIKey{
		Name:      name,
		Key:       key,
		KeyID:     id,
		CreatedAt: time.Now().Unix(),
	}, 0o600)
}

func loadAPIKey(cfg config.Config) (*SavedAPIKey, error) {
	var saved SavedAPIKey
	if err := state.ReadJSON(cfg.APIKeyFile, &saved); err != nil {
		return nil, err
	}
	if saved.Name == "" || saved.Key == "" {
		return nil, os.ErrNotExist
	}
	return &saved, nil
}

func smoke(ctx context.Context, client *Client, cfg config.Config, apiKey string) string {
	chatClient := client.WithTimeout(cfg.SmokeTimeout)
	modelsCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	ids, err := client.Models(modelsCtx, apiKey)
	cancel()
	if err != nil {
		log.Printf("[autosetup] smoke: cannot list models: %v", err)
		return "upstream_error"
	}
	var oc []string
	for _, id := range ids {
		if strings.HasPrefix(id, "oc/") {
			oc = append(oc, id)
		}
	}
	if len(oc) == 0 {
		log.Printf("[autosetup] smoke: no oc/* models; OpenCode Free is not connected yet. Pool+bind+key are ready.")
		return "waiting_provider"
	}
	var free, rest []string
	for _, id := range oc {
		if strings.HasSuffix(id, "-free") {
			free = append(free, id)
		} else {
			rest = append(rest, id)
		}
	}
	candidates := append(free, rest...)
	sawUnavailable := false
	for _, model := range candidates {
		chatCtx, cancel := context.WithTimeout(ctx, cfg.SmokeTimeout)
		status, text, err := chatClient.Chat(chatCtx, apiKey, model)
		cancel()
		if err != nil {
			log.Printf("[autosetup] smoke: model=%s error=%v", model, err)
			return "upstream_error"
		}
		lower := strings.ToLower(text)
		limitIn200 := status == 200 && strings.Contains(lower, "error") &&
			(strings.Contains(lower, "freeusagelimiterror") || strings.Contains(lower, "free usage limit"))
		verdict := status
		if limitIn200 {
			verdict = 429
		}
		log.Printf("[autosetup] smoke: model=%s http=%d verdict=%d", model, status, verdict)
		switch verdict {
		case 200:
			log.Printf("[autosetup] smoke OK — 9Router -> OpenCode Free path works")
			return "ok"
		case 429:
			log.Printf("[autosetup] smoke hit the free limit — path works, guard will hop")
			return "limit"
		case 502:
			if strings.Contains(lower, "proxy authorization required") {
				log.Printf("[autosetup] smoke 502 proxy authorization required — 9Router's wreq client cached old proxy credentials; restart 9Router")
				return "proxy_auth_stale"
			}
		case 401, 403:
			log.Printf("[autosetup] smoke auth rejected (http=%d)", status)
			return "auth"
		case 400, 404:
			sawUnavailable = true
			continue
		}
		log.Printf("[autosetup] smoke http=%d — upstream_error; pool+bind+key remain ready", status)
		return "upstream_error"
	}
	if sawUnavailable {
		return "unavailable"
	}
	return "upstream_error"
}

func dedupe(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
