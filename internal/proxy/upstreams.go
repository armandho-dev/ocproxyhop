package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Upstream is one SOCKS5 or HTTP CONNECT egress endpoint.
type Upstream struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Label    string `json:"label"`
}

func (u Upstream) Key() string {
	return fmt.Sprintf("%s:%d/%s", u.Host, u.Port, u.Label)
}

func (u Upstream) Display() string {
	label := u.Label
	if label == "" {
		label = "upstream"
	}
	return fmt.Sprintf("%s(%s:%d)", label, u.Host, u.Port)
}

// UpstreamsDoc mirrors upstreams.json written by the egress layer.
type UpstreamsDoc struct {
	Mode          string              `json:"mode"`
	AdvertiseHost string              `json:"advertise_host"`
	Providers     map[string]Provider `json:"providers"`
}

// Provider is one provider's upstream list.
type Provider struct {
	Upstreams []Upstream `json:"upstreams"`
}

// EgressState mirrors the fields the front proxy needs from egress-state.json.
type EgressState struct {
	ActiveProvider string `json:"active_provider"`
	Epoch          int    `json:"epoch"`
	Health         string `json:"health"`
}

type fileStamp struct {
	mod  time.Time
	size int64
}

// Store reads upstreams.json + egress-state.json and caches them by mtime.
type Store struct {
	upstreamsPath string
	statePath     string
	fallback      []Upstream

	mu       sync.RWMutex
	doc      UpstreamsDoc
	state    EgressState
	docStamp fileStamp
	stStamp  fileStamp

	deadMu sync.Mutex
	dead   map[string]time.Time
}

// NewStore creates a store. fallback is used only when upstreams.json has no
// masque entry (development or first boot).
func NewStore(upstreamsPath, statePath string, fallback []Upstream) *Store {
	return &Store{
		upstreamsPath: upstreamsPath,
		statePath:     statePath,
		fallback:      fallback,
		dead:          make(map[string]time.Time),
	}
}

// FallbackFromEnv is used only before entrypoint.sh has written upstreams.json.
// It points at the local MASQUE SOCKS endpoint; a missing tunnel fails closed.
func FallbackFromEnv() []Upstream {
	return []Upstream{{
		Kind:  "socks5",
		Host:  "127.0.0.1",
		Port:  envInt("MASQUE_SOCKS_PORT", 40000),
		Label: "masque-1",
	}}
}

func envInt(name string, def int) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func stampOf(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{mod: info.ModTime(), size: info.Size()}
}

func (s *Store) reloadLocked() {
	docStamp := stampOf(s.upstreamsPath)
	if docStamp != s.docStamp {
		var doc UpstreamsDoc
		if err := readJSONFile(s.upstreamsPath, &doc); err == nil {
			if doc.Providers == nil {
				doc.Providers = map[string]Provider{}
			}
			s.doc = doc
			s.docStamp = docStamp
		}
	}
	stStamp := stampOf(s.statePath)
	if stStamp != s.stStamp {
		var st EgressState
		if err := readJSONFile(s.statePath, &st); err == nil {
			s.state = st
			s.stStamp = stStamp
		}
	}
}

func readJSONFile(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("empty %s", path)
	}
	return json.Unmarshal(data, value)
}

// ActiveProvider returns the provider selected by the egress layer.
func (s *Store) ActiveProvider() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadLocked()
	return s.state.ActiveProvider
}

// Epoch returns the egress epoch; the relay closes tunnels when it changes.
func (s *Store) Epoch() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadLocked()
	return s.state.Epoch
}

// Health returns the egress layer's last reported health ("healthy" or
// "degraded"; empty before the first state write). The front proxy uses it to
// decide whether a failed CONNECT is worth waiting for a rotation to finish.
func (s *Store) Health() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadLocked()
	return s.state.Health
}

// Candidates returns the non-dead upstreams for a provider. In v1 the only
// provider is masque, which has exactly one upstream.
func (s *Store) Candidates(provider string) []Upstream {
	now := time.Now()
	s.mu.Lock()
	s.reloadLocked()
	state := s.state
	doc := s.doc
	s.mu.Unlock()

	if provider == "" {
		provider = state.ActiveProvider
	}
	if provider == "" {
		provider = "masque"
	}
	ups := doc.Providers[provider].Upstreams
	if len(ups) == 0 && provider == "masque" {
		ups = s.fallback
	}
	if len(ups) == 0 {
		return nil
	}

	s.deadMu.Lock()
	alive := make([]Upstream, 0, len(ups))
	for _, u := range ups {
		if until, ok := s.dead[u.Key()]; !ok || until.Before(now) {
			alive = append(alive, u)
		}
	}
	s.deadMu.Unlock()
	if len(alive) == 0 {
		return ups
	}
	return alive
}

// MarkDead puts an upstream in a short cooldown after a connection failure.
func (s *Store) MarkDead(u Upstream, cooldown time.Duration) {
	s.deadMu.Lock()
	s.dead[u.Key()] = time.Now().Add(cooldown)
	s.deadMu.Unlock()
}

// MarkAlive clears a cooldown after a successful connection.
func (s *Store) MarkAlive(u Upstream) {
	s.deadMu.Lock()
	delete(s.dead, u.Key())
	s.deadMu.Unlock()
}
