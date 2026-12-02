package supervisor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/router"
)

// TestSupervisorHelperProcess is not a real test: the test binary re-executes
// itself with OC_SUPERVISOR_HELPER=1 to act as a controllable child process.
func TestSupervisorHelperProcess(t *testing.T) {
	if os.Getenv("OC_SUPERVISOR_HELPER") != "1" {
		return
	}
	switch os.Getenv("OC_SUPERVISOR_HELPER_MODE") {
	case "exit1":
		os.Exit(1)
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	default:
		os.Exit(0)
	}
}

func helperManaged(mode string, critical bool) *managed {
	env := setEnv(os.Environ(),
		"OC_SUPERVISOR_HELPER", "1",
		"OC_SUPERVISOR_HELPER_MODE", mode,
	)
	return newManaged("helper-"+mode, []string{os.Args[0], "-test.run=^TestSupervisorHelperProcess$"}, env, critical)
}

func waitUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestManagedExitCountsFailureAndRestarts(t *testing.T) {
	m := helperManaged("exit1", true)
	m.start()

	waitUntil(t, 5*time.Second, "first exit", func() bool {
		m.poll(time.Now())
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.proc == nil && m.failures == 1
	})

	m.mu.Lock()
	firstStart := m.lastStart
	m.nextRestart = time.Now().Add(-time.Second)
	m.mu.Unlock()

	m.maybeRestart(time.Now())
	waitUntil(t, 5*time.Second, "restart", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.lastStart.After(firstStart)
	})
	m.stop(2 * time.Second)
}

func TestManagedGivesUpAfterRepeatedFailures(t *testing.T) {
	m := helperManaged("exit1", true)
	m.mu.Lock()
	m.failures = 5
	m.mu.Unlock()
	m.start()

	waitUntil(t, 5*time.Second, "give up", func() bool {
		return m.poll(time.Now())
	})
	m.mu.Lock()
	gaveUp := m.gaveUp
	m.mu.Unlock()
	if !gaveUp {
		t.Fatal("critical child did not give up after >5 failures")
	}
}

func TestManagedStopTerminatesChild(t *testing.T) {
	m := helperManaged("sleep", true)
	m.start()
	if !m.running() {
		t.Fatal("child did not start")
	}
	m.stop(3 * time.Second)
	waitUntil(t, 2*time.Second, "child exit after stop", func() bool {
		return !m.running()
	})
}

func TestSupervisorShutdownStopsAllChildren(t *testing.T) {
	s := &supervisor{cfg: config.Config{ShutdownGrace: 3 * time.Second}}
	s.egress = helperManaged("sleep", true)
	s.front = helperManaged("sleep", true)
	s.guard = helperManaged("sleep", false)
	children := []*managed{s.egress, s.front, s.guard}
	for _, m := range children {
		m.start()
		if !m.running() {
			t.Fatalf("%s did not start", m.name)
		}
	}

	s.shutdown()

	for _, m := range children {
		m := m
		waitUntil(t, 2*time.Second, m.name+" exit after shutdown", func() bool {
			return !m.running()
		})
	}
}

func TestTickRestartsGuardWhenAPIKeyChanges(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "autosetup-state.json")
	keyPath := filepath.Join(dir, "guard-api-key.json")
	state, err := json.Marshal(router.AutosetupState{
		Status:     "ready",
		ProxyURL:   "http://user:pass@ocproxyhop:1080",
		RouterBase: "http://9router:20128",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, state, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := json.Marshal(router.SavedAPIKey{Name: "guard", Key: "new"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OC_SUPERVISOR_HELPER", "1")
	t.Setenv("OC_SUPERVISOR_HELPER_MODE", "sleep")

	s := &supervisor{cfg: config.Config{
		AutosetupEnabled: true,
		StateDir:         dir,
		StateFile:        statePath,
		APIKeyFile:       keyPath,
		ProxyUser:        "user",
		ProxyPass:        "pass",
		ProxyAlias:       "ocproxyhop",
		ProxyPort:        1080,
		PythonBin:        os.Args[0],
		GuardScript:      "-test.run=^TestSupervisorHelperProcess$",
		RouterBase:       "http://9router:20128",
		ControlPort:      1,
		ShutdownGrace:    2 * time.Second,
	}}
	s.setupDone = true
	s.smokeVerdict = "ok"
	s.guardStarted = true
	s.guardURL = "http://user:pass@ocproxyhop:1080"
	s.guardKey = "old"
	old := helperManaged("sleep", false)
	s.guard = old
	old.start()

	s.tick(time.Now(), context.Background())

	if s.guard == old {
		t.Fatal("guard was not replaced after the API key changed")
	}
	if s.guardKey != "new" {
		t.Fatalf("guardKey = %q, want new", s.guardKey)
	}
	if old.running() {
		t.Fatal("old guard is still running")
	}
	if !s.guard.running() {
		t.Fatal("new guard did not start")
	}
	s.guard.stop(2 * time.Second)
}

func TestBackoffIsMonotonicAndCapped(t *testing.T) {
	last := time.Duration(0)
	for failures := 1; failures <= 8; failures++ {
		d := backoff(failures)
		if d < last {
			t.Fatalf("backoff(%d)=%s < previous %s", failures, d, last)
		}
		last = d
	}
	if got := backoff(100); got != 60*time.Second {
		t.Fatalf("backoff(100)=%s, want 60s", got)
	}
	if got := backoff(0); got != 2*time.Second {
		t.Fatalf("backoff(0)=%s, want 2s", got)
	}
}

func TestSetEnvReplacesEarlierDuplicates(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"PROXY_PASS=",
		"HOP_TOKEN=old",
		"PROXY_PASS=stale",
	}
	got := setEnv(env, "PROXY_PASS", "generated", "HOP_TOKEN", "new")
	if countKey(got, "PROXY_PASS") != 1 || valueOf(got, "PROXY_PASS") != "generated" {
		t.Fatalf("PROXY_PASS entries = %v", got)
	}
	if countKey(got, "HOP_TOKEN") != 1 || valueOf(got, "HOP_TOKEN") != "new" {
		t.Fatalf("HOP_TOKEN entries = %v", got)
	}
	if valueOf(got, "PATH") != "/usr/bin" {
		t.Fatalf("PATH lost: %v", got)
	}
}

func TestSetEnvEmptyValueWins(t *testing.T) {
	got := setEnv([]string{"ROUTER_PASSWORD=secret"}, "ROUTER_PASSWORD", "")
	if valueOf(got, "ROUTER_PASSWORD") != "" || countKey(got, "ROUTER_PASSWORD") != 1 {
		t.Fatalf("env = %v", got)
	}
}

func countKey(env []string, key string) int {
	n := 0
	for _, entry := range env {
		if strings.HasPrefix(entry, key+"=") {
			n++
		}
	}
	return n
}

func valueOf(env []string, key string) string {
	for _, entry := range env {
		if strings.HasPrefix(entry, key+"=") {
			return strings.TrimPrefix(entry, key+"=")
		}
	}
	return ""
}
