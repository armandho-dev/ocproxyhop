package router

// Pool mirrors the subset of 9Router's proxy-pool record we rely on.
type Pool struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	ProxyURL    string `json:"proxyUrl"`
	NoProxy     string `json:"noProxy"`
	IsActive    bool   `json:"isActive"`
	StrictProxy bool   `json:"strictProxy"`
	TestStatus  string `json:"testStatus"`
	LastError   string `json:"lastError"`
}

// PoolSpec is the body sent to POST/PUT /api/proxy-pools.
type PoolSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	ProxyURL    string `json:"proxyUrl"`
	NoProxy     string `json:"noProxy"`
	IsActive    bool   `json:"isActive"`
	StrictProxy bool   `json:"strictProxy"`
}

// TestResult is 9Router's response to POST /api/proxy-pools/{id}/test.
type TestResult struct {
	OK         bool   `json:"ok"`
	Status     int    `json:"status"`
	StatusText string `json:"statusText"`
	Error      string `json:"error"`
	ElapsedMS  int    `json:"elapsedMs"`
	TestedAt   string `json:"testedAt"`
}

// APIKeyRecord is the shape returned by GET/POST /api/keys. 9Router versions
// differ on whether the secret is at key, apiKey, or apiKeyRecord.key.
type APIKeyRecord struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Key          string         `json:"key"`
	APIKey       string         `json:"apiKey"`
	APIKeyRecord map[string]any `json:"apiKeyRecord"`
}

// Key returns the readable secret, if this 9Router version exposes one.
func (k APIKeyRecord) KeyValue() string {
	if k.Key != "" {
		return k.Key
	}
	if k.APIKey != "" {
		return k.APIKey
	}
	if v, ok := k.APIKeyRecord["key"].(string); ok {
		return v
	}
	if v, ok := k.APIKeyRecord["apiKey"].(string); ok {
		return v
	}
	return ""
}

// KeyID returns the record id from either shape.
func (k APIKeyRecord) KeyID() string {
	if k.ID != "" {
		return k.ID
	}
	if v, ok := k.APIKeyRecord["id"].(string); ok {
		return v
	}
	return ""
}

// SavedAPIKey is persisted at 0600 in the state volume.
type SavedAPIKey struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	KeyID     string `json:"key_id,omitempty"`
	CreatedAt int64  `json:"created_at,omitempty"`
}

// AutosetupState is written to autosetup-state.json and consumed by the
// supervisor, guard, and healthcheck.
type AutosetupState struct {
	PoolID          string   `json:"pool_id"`
	APIKeyFile      string   `json:"api_key_file"`
	SmokeVerdict    string   `json:"smoke_verdict"`
	RouterVersion   string   `json:"router_version"`
	Status          string   `json:"status"`
	KeyName         string   `json:"key_name"`
	KeySource       string   `json:"key_source"`
	PoolURLChanged  bool     `json:"pool_url_changed"`
	ProxyScheme     string   `json:"proxy_scheme"`
	ProxyURL        string   `json:"proxy_url"`
	ProxyHost       string   `json:"proxy_host"`
	ProxyCandidates []string `json:"proxy_candidates,omitempty"`
	RouterBase      string   `json:"router_base"`
	Error           string   `json:"error"`
	UpdatedAt       int64    `json:"updated_at"`
}
