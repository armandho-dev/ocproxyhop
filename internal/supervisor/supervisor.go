// Package supervisor runs the Go front proxy, the Python WARP MASQUE egress,
// the Go autosetup loop, and the Python guard.
package supervisor

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/router"
	"ocproxyhop/internal/state"
)

// Run starts the supervisor and blocks until a signal or a fatal child exit.
func Run(parent context.Context, cfg config.Config) int {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGTERM, os.Interrupt)
	defer stop()

	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "guard"), 0o755); err != nil {
		log.Printf("[supervisor] cannot create state dir: %v", err)
		return 1
	}

	proxyPass := cfg.ProxyPass
	if proxyPass == "" {
		v, generated, err := state.LoadOrCreateSecret("PROXY_PASS", filepath.Join(cfg.StateDir, "proxy-pass"))
		if err != nil {
			log.Printf("[supervisor] cannot load/generate PROXY_PASS: %v", err)
			return 1
		}
		proxyPass = v
		if generated {
			log.Printf("[supervisor] PROXY_PASS was empty; generated and saved it to %s (0600, not printed)", filepath.Join(cfg.StateDir, "proxy-pass"))
		}
	}
	hopToken := cfg.HopToken
	if hopToken == "" {
		v, generated, err := state.LoadOrCreateSecret("HOP_TOKEN", filepath.Join(cfg.StateDir, "hop-token"))
		if err != nil {
			log.Printf("[supervisor] cannot load/generate HOP_TOKEN: %v", err)
			return 1
		}
		hopToken = v
		if generated {
			log.Printf("[supervisor] HOP_TOKEN was empty; generated and saved it to %s (0600, not printed)", filepath.Join(cfg.StateDir, "hop-token"))
		}
	}
	cfg.ProxyPass = proxyPass
	cfg.HopToken = hopToken

	s := &supervisor{cfg: cfg}
	if err := s.init(); err != nil {
		log.Printf("[supervisor] init: %v", err)
		return 1
	}
	return s.run(ctx)
}

type setupResult struct {
	code int
	st   router.AutosetupState
}

type supervisor struct {
	cfg config.Config

	egress *managed
	front  *managed
	guard  *managed

	setupRunning bool
	setupCh      chan setupResult
	setupDone    bool
	smokeVerdict string
	nextSetup    time.Time
	guardStarted bool
	guardURL     string
	guardKey     string
	lastBeat     time.Time

	syncRunning bool
	syncCh      chan router.SyncResult
	nextSync    time.Time
}

func (s *supervisor) init() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s.setupCh = make(chan setupResult, 1)
	s.syncCh = make(chan router.SyncResult, 1)

	egressEnv := setEnv(s.baseEnv(),
		"OC_ROLE", "egress",
		"WARP_STATE_DIR", s.warpStateDir(),
		"EGRESS_BIND_HOST", "127.0.0.1",
		"EGRESS_ADVERTISE_HOST", "127.0.0.1",
		"CONTROL_HOST", s.cfg.ControlHost,
		"CONTROL_PORT", strconv.Itoa(s.cfg.ControlPort),
	)
	s.egress = newManaged("egress", []string{s.cfg.EgressScript}, egressEnv, true)

	frontEnv := setEnv(s.baseEnv(),
		"FRONT_PROXY_HOST", s.cfg.FrontHost,
		"FRONT_PROXY_PORT", strconv.Itoa(s.cfg.FrontPort),
		"WARP_STATE_DIR", s.warpStateDir(),
	)
	s.front = newManaged("front", []string{exe, "front"}, frontEnv, true)

	// RESTART_MAX_FAILURES was configurable in the Python supervisor;
	// keep the same knob for the critical children.
	if s.cfg.RestartMaxFailures > 0 {
		s.egress.maxFailures = s.cfg.RestartMaxFailures
		s.front.maxFailures = s.cfg.RestartMaxFailures
	}

	s.guard = newManaged("guard", []string{s.cfg.PythonBin, s.cfg.GuardScript}, s.guardEnv("", "", s.readAPIKey()), false)
	return nil
}

func (s *supervisor) run(ctx context.Context) int {
	log.Printf("[supervisor] ocproxyhop-go start (state=%s, router=%s)", s.cfg.StateDir, s.cfg.RouterBase)
	s.egress.start()
	s.front.start()
	s.writeHeartbeat(time.Now())

	// Five seconds is responsive enough for autosetup/guard startup and keeps
	// the internal health poll and child-process checks quiet.
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("[supervisor] signal received; shutting down")
			s.shutdown()
			return 0
		case res := <-s.setupCh:
			s.setupRunning = false
			s.handleSetupResult(res)
		case res := <-s.syncCh:
			s.syncRunning = false
			s.handleSyncResult(res)
		case now := <-ticker.C:
			if s.egress.poll(now) {
				log.Printf("[supervisor] egress gave up; exiting")
				s.shutdown()
				return 1
			}
			s.egress.maybeRestart(now)
			if s.front.poll(now) {
				log.Printf("[supervisor] front proxy gave up; exiting")
				s.shutdown()
				return 1
			}
			s.front.maybeRestart(now)
			if s.guardStarted {
				s.guard.poll(now)
				s.guard.maybeRestart(now)
			}
			s.tick(now, ctx)
			s.writeHeartbeat(now)
		}
	}
}

func (s *supervisor) tick(now time.Time, ctx context.Context) {
	egressReady := httpOK("http://" + s.cfg.ControlDialHost() + ":" + strconv.Itoa(s.cfg.ControlPort) + "/healthz")

	if !s.cfg.AutosetupEnabled {
		if egressReady && !s.setupDone {
			s.setupDone = true
			s.nextSync = time.Now()
			log.Printf("[supervisor] manual mode (AUTOSETUP_ENABLED=false): create the pool yourself in 9Router: "+
				"Proxy URL http://<PROXY_USER>:<PROXY_PASS>@%s:%d, No Proxy localhost,127.0.0.1,.internal, Active ON, Strict Proxy ON, bind to OpenCode Free.",
				s.cfg.ProxyAlias, s.cfg.ProxyPort)
		}
		if s.setupDone && !s.guardStarted {
			s.startGuard()
		}
	} else {
		if egressReady && !s.setupRunning && !s.setupDone && !now.Before(s.nextSetup) {
			s.startAutosetup(ctx)
		}
		if s.setupDone && !s.setupRunning && s.smokeVerdict != "ok" && s.smokeVerdict != "limit" && !now.Before(s.nextSetup) {
			s.startAutosetup(ctx)
		}
		if s.setupDone && !s.guardStarted {
			s.startGuard()
		}
	}
	if s.setupDone && !s.setupRunning && s.cfg.OpenCodeSyncEnabled &&
		!s.syncRunning && !now.Before(s.nextSync) {
		s.startOpenCodeSync(ctx)
	}
	if s.guardStarted {
		if st, err := s.readState(); err == nil {
			key := s.readAPIKey()
			urlChanged := st.ProxyURL != "" && st.ProxyURL != s.guardURL
			keyChanged := key != "" && key != s.guardKey
			if urlChanged || keyChanged {
				switch {
				case urlChanged && keyChanged:
					log.Printf("[supervisor] proxy URL and guard API key changed; restarting guard")
				case urlChanged:
					log.Printf("[supervisor] proxy URL changed; restarting guard")
				default:
					log.Printf("[supervisor] guard API key changed; restarting guard")
				}
				s.guard.stop(s.cfg.ShutdownGrace)
				s.startGuard()
			}
		}
	}
}

func (s *supervisor) startAutosetup(ctx context.Context) {
	s.setupRunning = true
	log.Printf("[supervisor] starting autosetup")
	go func() {
		setupCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		code, st := router.RunAutosetup(setupCtx, s.cfg)
		s.setupCh <- setupResult{code: code, st: st}
	}()
}

func (s *supervisor) handleSetupResult(res setupResult) {
	s.nextSetup = time.Now().Add(s.cfg.AutosetupRetry)
	if res.code == 0 {
		s.setupDone = true
		s.smokeVerdict = res.st.SmokeVerdict
		log.Printf("[supervisor] autosetup ready (smoke=%s); pool bound fail-closed, guard key saved", s.smokeVerdict)
		if !s.guardStarted {
			s.startGuard()
		}
		// Reconcile the dashboard model list and client header right away,
		// then every OpenCodeSyncInterval.
		s.nextSync = time.Now()
		return
	}
	log.Printf("[supervisor] autosetup not ready (%s: %s); retrying in %s", res.st.Status, res.st.Error, s.cfg.AutosetupRetry)
}

func (s *supervisor) startOpenCodeSync(ctx context.Context) {
	s.syncRunning = true
	log.Printf("[opencode-sync] reconciling dashboard models and client header")
	go func() {
		base := s.cfg.RouterBase
		if st, err := s.readState(); err == nil && st.RouterBase != "" {
			base = st.RouterBase
		}
		syncCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		client := router.NewClient(base, 90*time.Second)
		s.syncCh <- router.SyncOpenCode(syncCtx, client, s.cfg)
	}()
}

func (s *supervisor) handleSyncResult(res router.SyncResult) {
	if res.Error != "" {
		log.Printf("[opencode-sync] incomplete: %s", res.Error)
		s.nextSync = time.Now().Add(15 * time.Minute)
		return
	}
	if len(res.Added) > 0 || len(res.Removed) > 0 || res.Headers {
		log.Printf("[opencode-sync] live=%d added=%v removed=%v header_updated=%v",
			res.LiveModels, res.Added, res.Removed, res.Headers)
	}
	interval := s.cfg.OpenCodeSyncInterval
	if interval < 5*time.Minute {
		interval = 5 * time.Minute
	}
	s.nextSync = time.Now().Add(interval)
}

func (s *supervisor) startGuard() {
	st, err := s.readState()
	routerBase := s.cfg.RouterBase
	proxyURL := s.cfg.DefaultProxyURL()
	if err == nil {
		if st.RouterBase != "" {
			routerBase = st.RouterBase
		}
		if st.ProxyURL != "" {
			proxyURL = st.ProxyURL
		}
	}
	// Read the key once so the child env and the change detector agree.
	key := s.readAPIKey()
	s.guard = newManaged("guard", []string{s.cfg.PythonBin, s.cfg.GuardScript}, s.guardEnv(routerBase, proxyURL, key), false)
	s.guard.start()
	s.guardStarted = true
	s.guardURL = proxyURL
	s.guardKey = key
}

func (s *supervisor) readState() (router.AutosetupState, error) {
	var st router.AutosetupState
	err := readJSONFile(s.cfg.StateFile, &st)
	return st, err
}

func (s *supervisor) readAPIKey() string {
	var saved router.SavedAPIKey
	if err := readJSONFile(s.cfg.APIKeyFile, &saved); err == nil {
		return saved.Key
	}
	return os.Getenv("NINE_ROUTER_API_KEY")
}

func (s *supervisor) guardEnv(routerBase, proxyURL, apiKey string) []string {
	if routerBase == "" {
		routerBase = s.cfg.RouterBase
		if routerBase == "" {
			routerBase = "http://9router:20128"
		}
	}
	if proxyURL == "" {
		proxyURL = s.cfg.DefaultProxyURL()
	}
	env := s.baseEnv()
	env = setEnv(env,
		"ROUTER_BASE", routerBase,
		"HOP_URL", "http://"+s.cfg.ControlDialHost()+":"+strconv.Itoa(s.cfg.ControlPort)+"/hop",
		"EXPECTED_PROXY_URL", proxyURL,
		"ROUTER_PASSWORD", s.cfg.RouterPassword,
		"POOL_NAME", s.cfg.PoolName,
		"NINE_ROUTER_API_KEY", apiKey,
		"GUARD_STATE_FILE", filepath.Join(s.cfg.StateDir, "guard", "state.json"),
		"AUTOSETUP_STATE_FILE", s.cfg.StateFile,
	)
	return env
}

func (s *supervisor) baseEnv() []string {
	return setEnv(os.Environ(),
		"OC_STATE_DIR", s.cfg.StateDir,
		"OC_PROXYHOP_HOME", s.cfg.HomeDir,
		"WARP_PROXY_USER", s.cfg.ProxyUser,
		"WARP_PROXY_PASS", s.cfg.ProxyPass,
		"PROXY_USER", s.cfg.ProxyUser,
		"PROXY_PASS", s.cfg.ProxyPass,
		"HOP_TOKEN", s.cfg.HopToken,
		"WARP_STATE_DIR", s.warpStateDir(),
	)
}

func (s *supervisor) warpStateDir() string {
	if v := os.Getenv("WARP_STATE_DIR"); v != "" {
		return v
	}
	return filepath.Join(s.cfg.StateDir, "warp")
}

func (s *supervisor) writeHeartbeat(now time.Time) {
	if now.Sub(s.lastBeat) < 5*time.Second {
		return
	}
	s.lastBeat = now
	st, _ := s.readState()
	// Never put ProxyURL in the heartbeat: it embeds the proxy password and
	// this file is world-readable (0644), unlike proxy-pass (0600).
	data := map[string]any{
		"ts":             now.Unix(),
		"pid":            os.Getpid(),
		"egress_running": s.egress.running(),
		"front_running":  s.front.running(),
		"guard_running":  s.guardStarted && s.guard.running(),
		"setup_done":     s.setupDone,
		"smoke_verdict":  s.smokeVerdict,
		"proxy_host":     st.ProxyHost,
		"proxy_scheme":   st.ProxyScheme,
		"router_base":    st.RouterBase,
	}
	if err := state.WriteJSON(s.cfg.HeartbeatFile, data, 0o644); err != nil {
		log.Printf("[supervisor] heartbeat: %v", err)
	}
}

func (s *supervisor) shutdown() {
	deadline := time.Now().Add(s.cfg.ShutdownGrace)
	for _, p := range []*managed{s.front, s.guard, s.egress} {
		if p != nil {
			p.terminate()
		}
	}
	for time.Now().Before(deadline) {
		done := true
		for _, p := range []*managed{s.front, s.guard, s.egress} {
			if p != nil && p.running() {
				done = false
				break
			}
		}
		if done {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, p := range []*managed{s.front, s.guard, s.egress} {
		if p != nil {
			p.kill()
		}
	}
	log.Printf("[supervisor] stopped")
}

// controlClient is reused by the 1s supervisor loop. Creating a new
// http.Client/Transport every tick leaked an idle keep-alive connection per
// second because no transport was ever closed.
var controlClient = &http.Client{
	Timeout:   5 * time.Second,
	Transport: &http.Transport{Proxy: nil},
}

// httpOK checks a local endpoint without honoring HTTP_PROXY.
func httpOK(url string) bool {
	resp, err := controlClient.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// Drain the tiny JSON body so the transport can reuse the connection;
	// closing an unread body makes Go drop it.
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

func readJSONFile(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

// managed is a child process with restart/backoff semantics.
type managed struct {
	name     string
	cmd      []string
	env      []string
	critical bool

	mu          sync.Mutex
	proc        *exec.Cmd
	done        chan error
	exited      bool
	failures    int
	maxFailures int
	nextRestart time.Time
	lastStart   time.Time
	gaveUp      bool
	stopping    bool
}

func newManaged(name string, cmd, env []string, critical bool) *managed {
	return &managed{name: name, cmd: cmd, env: env, critical: critical, maxFailures: 5}
}

func (m *managed) failureLimit() int {
	if m.maxFailures > 0 {
		return m.maxFailures
	}
	return 5
}

func (m *managed) start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startLocked()
}

func (m *managed) startLocked() {
	m.stopping = false
	m.nextRestart = time.Time{}
	cmd := exec.Command(m.cmd[0], m.cmd[1:]...)
	cmd.Env = m.env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	configureCommand(cmd)
	if err := cmd.Start(); err != nil {
		log.Printf("[%s] start failed: %v", m.name, err)
		m.failures++
		if m.critical && m.failures > m.failureLimit() {
			m.gaveUp = true
			log.Printf("[%s] gave up after %d start failures", m.name, m.failures)
			return
		}
		m.nextRestart = time.Now().Add(backoff(m.failures))
		return
	}
	m.proc = cmd
	m.exited = false
	m.done = make(chan error, 1)
	m.lastStart = time.Now()
	log.Printf("[%s] started (pid=%d): %s", m.name, cmd.Process.Pid, strings.Join(m.cmd, " "))
	go func(done chan<- error) {
		err := cmd.Wait()
		m.mu.Lock()
		m.exited = true
		m.mu.Unlock()
		done <- err
	}(m.done)
}

func (m *managed) running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proc != nil && m.proc.Process != nil && !m.exited
}

func (m *managed) poll(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping || m.gaveUp {
		return m.gaveUp && m.critical
	}
	if m.proc == nil {
		return false
	}
	select {
	case err := <-m.done:
		ran := time.Since(m.lastStart)
		rc := 0
		if err != nil {
			rc = 1
		}
		m.proc = nil
		if ran > 120*time.Second {
			m.failures = 0
		}
		m.failures++
		log.Printf("[%s] exited (rc=%d, failure %d, ran %s)", m.name, rc, m.failures, ran.Round(time.Second))
		if m.critical && m.failures > m.failureLimit() {
			m.gaveUp = true
			log.Printf("[%s] gave up after %d failures", m.name, m.failures)
			return true
		}
		m.nextRestart = now.Add(backoff(m.failures))
	default:
	}
	return false
}

func (m *managed) maybeRestart(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc != nil || m.stopping || m.gaveUp {
		return
	}
	if m.nextRestart.IsZero() || !now.Before(m.nextRestart) {
		m.startLocked()
	}
}

func (m *managed) terminate() {
	m.mu.Lock()
	m.stopping = true
	proc := m.proc
	m.mu.Unlock()
	if proc != nil && proc.Process != nil {
		_ = terminateProcess(proc.Process)
	}
}

func (m *managed) kill() {
	m.mu.Lock()
	proc := m.proc
	m.mu.Unlock()
	if proc != nil && proc.Process != nil {
		_ = killProcess(proc.Process)
	}
}

func (m *managed) stop(grace time.Duration) {
	m.terminate()
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !m.running() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	m.kill()
}

func backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := 2 * time.Second * time.Duration(1<<uint(min(failures-1, 5)))
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

// setEnv returns env with each key set to the last supplied value, removing
// earlier duplicates. Child processes must not inherit a stale/empty compose
// value (for example PROXY_PASS="") ahead of the value generated here: Go's
// os.Getenv returns the first match, so appending alone is not enough.
func setEnv(env []string, pairs ...string) []string {
	for i := 0; i+1 < len(pairs); i += 2 {
		key, value := pairs[i], pairs[i+1]
		prefix := key + "="
		out := make([]string, 0, len(env)+1)
		for _, entry := range env {
			if !strings.HasPrefix(entry, prefix) {
				out = append(out, entry)
			}
		}
		env = append(out, prefix+value)
	}
	return env
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
