// Package config reads ocproxyhop's environment configuration.
package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the single source of truth for the Go core. Every field has an
// environment override so the container image stays configuration-compatible
// with the Python implementation.
type Config struct {
	StateDir string

	RouterBase      string
	RouterContainer string
	RouterPassword  string
	RouterPort      int

	ProxyUser        string
	ProxyPass        string
	ProxyHost        string // explicit override; empty means auto-discover
	ProxyAlias       string // DNS alias advertised on shared Docker networks
	ProxyPort        int
	ProxyURLOverride string

	PoolName     string
	KeyName      string
	PresetAPIKey string

	StateFile  string
	APIKeyFile string

	HealthTimeout time.Duration
	HealthPoll    time.Duration
	SmokeTimeout  time.Duration
	SkipSmoke     bool
	// UserWallDetection enables 9Router's request-details observability so
	// the guard can see a user 429 and reroll immediately. 9Router leaves it
	// off by default; without it the guard is blind to user chat errors.
	UserWallDetection bool

	AutosetupEnabled bool
	AutosetupRetry   time.Duration

	OpenCodeSyncEnabled  bool
	OpenCodeSyncInterval time.Duration

	DockerDiscovery bool
	DockerHost      string

	ControlHost string
	ControlPort int

	FrontHost string
	FrontPort int
	// FrontGrace is how long a new CONNECT waits while the egress is
	// rotating/repairing before it fails closed.
	FrontGrace time.Duration

	HopToken string

	HomeDir      string
	PythonBin    string
	GuardScript  string
	EgressScript string

	HeartbeatFile string
	LogLevel      string

	HostIP string

	ShutdownGrace      time.Duration
	RestartMaxFailures int
}

// Load reads the process environment. It never fails: invalid numeric values
// fall back to safe defaults so a bad env var cannot prevent startup.
func Load() Config {
	stateDir := env("OC_STATE_DIR", "/var/lib/ocproxyhop")
	proxyPort := envInt("FRONT_PROXY_PORT", envInt("PROXY_PORT", 1080))
	routerPort := envInt("ROUTER_PORT", 20128)

	cfg := Config{
		StateDir: stateDir,

		RouterBase:      strings.TrimRight(env("ROUTER_BASE", ""), "/"),
		RouterContainer: env("ROUTER_CONTAINER", "9router"),
		RouterPassword:  firstNonEmpty(os.Getenv("INITIAL_PASSWORD"), os.Getenv("ROUTER_PASSWORD")),
		RouterPort:      routerPort,

		ProxyUser:        firstNonEmpty(os.Getenv("PROXY_USER"), os.Getenv("WARP_PROXY_USER"), "ocproxyhop"),
		ProxyPass:        firstNonEmpty(os.Getenv("PROXY_PASS"), os.Getenv("WARP_PROXY_PASS"), readSecret(filepath.Join(stateDir, "proxy-pass"))),
		ProxyHost:        strings.TrimSpace(os.Getenv("PROXY_HOST")),
		ProxyAlias:       env("PROXY_ALIAS", "ocproxyhop"),
		ProxyPort:        proxyPort,
		ProxyURLOverride: strings.TrimSpace(os.Getenv("PROXY_URL")),

		PoolName:     env("POOL_NAME", "ocproxyhop"),
		KeyName:      env("GUARD_KEY_NAME", "ocproxyhop"),
		PresetAPIKey: os.Getenv("NINE_ROUTER_API_KEY"),

		StateFile:  env("AUTOSETUP_STATE_FILE", filepath.Join(stateDir, "autosetup-state.json")),
		APIKeyFile: env("GUARD_API_KEY_FILE", filepath.Join(stateDir, "guard-api-key.json")),

		HealthTimeout: time.Duration(envInt("AUTOSETUP_HEALTH_TIMEOUT_S", 120)) * time.Second,
		HealthPoll:    time.Second,
		SmokeTimeout:  time.Duration(envInt("AUTOSETUP_SMOKE_TIMEOUT_S", 120)) * time.Second,
		SkipSmoke:     envBool("SKIP_SMOKE", false),

		UserWallDetection: envBool("USER_WALL_DETECTION", true),

		AutosetupEnabled: envBool("AUTOSETUP_ENABLED", true),
		AutosetupRetry:   time.Duration(envInt("AUTOSETUP_RETRY_S", 60)) * time.Second,

		OpenCodeSyncEnabled:  envBool("OPENCODE_SYNC_ENABLED", true),
		OpenCodeSyncInterval: time.Duration(envInt("OPENCODE_SYNC_INTERVAL_S", 21600)) * time.Second,

		DockerDiscovery: envBool("DOCKER_DISCOVERY", true),
		DockerHost:      env("DOCKER_HOST", "unix:///var/run/docker.sock"),

		ControlHost: env("CONTROL_HOST", "127.0.0.1"),
		ControlPort: envInt("CONTROL_PORT", 18080),

		FrontHost:  env("FRONT_PROXY_HOST", "0.0.0.0"),
		FrontPort:  proxyPort,
		FrontGrace: time.Duration(envInt("FRONT_GRACE_S", 45)) * time.Second,

		HopToken: os.Getenv("HOP_TOKEN"),

		HomeDir:      env("OC_PROXYHOP_HOME", "/opt/ocproxyhop"),
		PythonBin:    env("PYTHON_BIN", "python3"),
		GuardScript:  env("GUARD_SCRIPT", filepath.Join(env("OC_PROXYHOP_HOME", "/opt/ocproxyhop"), "guard.py")),
		EgressScript: env("EGRESS_SCRIPT", "/usr/local/bin/entrypoint.sh"),

		HeartbeatFile: env("HEARTBEAT_FILE", filepath.Join(stateDir, "supervisor-heartbeat")),
		LogLevel:      env("LOG_LEVEL", "info"),

		HostIP: strings.TrimSpace(os.Getenv("HOST_IP")),

		ShutdownGrace:      time.Duration(envInt("SHUTDOWN_GRACE_S", 15)) * time.Second,
		RestartMaxFailures: envInt("RESTART_MAX_FAILURES", 5),
	}

	if cfg.ProxyHost == "auto" {
		cfg.ProxyHost = ""
	}
	return cfg
}

// ControlDialHost is the address children and the healthcheck should use to
// reach the control server. A wildcard bind is reached via loopback.
func (c Config) ControlDialHost() string {
	switch c.ControlHost {
	case "", "0.0.0.0", "::", "[::]":
		return "127.0.0.1"
	default:
		return c.ControlHost
	}
}

// ProxyURL builds the pool URL for a host. Credentials are URL-escaped so
// passwords containing @, :, or / cannot corrupt the URL.
func (c Config) ProxyURL(host string) string {
	return c.ProxyURLScheme("http", host)
}

// DefaultProxyURL is the pool URL used before autosetup has recorded the
// reachable host: explicit PROXY_HOST, then HOST_IP, then the Docker alias.
func (c Config) DefaultProxyURL() string {
	host := c.ProxyAlias
	if c.ProxyHost != "" {
		host = c.ProxyHost
	} else if c.HostIP != "" {
		host = c.HostIP
	}
	return c.ProxyURL(host)
}

// ProxyURLScheme is ProxyURL with an explicit scheme (http or socks5).
func (c Config) ProxyURLScheme(scheme, host string) string {
	if c.ProxyURLOverride != "" {
		return c.ProxyURLOverride
	}
	return scheme + "://" + c.proxyAuth() + formatHostPort(host, c.ProxyPort)
}

func formatHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func (c Config) proxyAuth() string {
	if c.ProxyUser == "" {
		return ""
	}
	return urlEscape(c.ProxyUser) + ":" + urlEscape(c.ProxyPass) + "@"
}

// urlEscape matches urllib.parse.quote(safe="") closely enough for proxy
// credentials: keep unreserved characters, percent-encode everything else.
func urlEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[ch>>4])
		b.WriteByte(hex[ch&0x0f])
	}
	return b.String()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// readSecret reads a one-line secret from path. A missing or unreadable file
// is treated as empty: the supervisor generates it later.
func readSecret(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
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

func envBool(name string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
