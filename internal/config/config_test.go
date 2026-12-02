package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyURLEscapesCredentials(t *testing.T) {
	cfg := Config{
		ProxyUser: "user@example.com",
		ProxyPass: "p@ss:word/with?chars",
		ProxyPort: 1080,
	}
	got := cfg.ProxyURL("proxy.internal")
	want := "http://user%40example.com:p%40ss%3Aword%2Fwith%3Fchars@proxy.internal:1080"
	if got != want {
		t.Fatalf("ProxyURL = %q, want %q", got, want)
	}
}

func TestProxyURLOverrideWins(t *testing.T) {
	cfg := Config{
		ProxyUser:        "u",
		ProxyPass:        "p",
		ProxyPort:        1080,
		ProxyURLOverride: "http://override:3128",
	}
	if got := cfg.ProxyURL("ignored"); got != "http://override:3128" {
		t.Fatalf("ProxyURL = %q", got)
	}
}

func TestProxyURLWithoutUser(t *testing.T) {
	cfg := Config{ProxyPort: 1080}
	if got := cfg.ProxyURL("host"); got != "http://host:1080" {
		t.Fatalf("ProxyURL = %q", got)
	}
}

func TestDefaultProxyURLPrefersExplicitHosts(t *testing.T) {
	cfg := Config{ProxyPort: 1080, ProxyAlias: "ocproxyhop"}
	if got := cfg.DefaultProxyURL(); got != "http://ocproxyhop:1080" {
		t.Fatalf("DefaultProxyURL alias = %q", got)
	}
	cfg.HostIP = "192.0.2.10"
	if got := cfg.DefaultProxyURL(); got != "http://192.0.2.10:1080" {
		t.Fatalf("DefaultProxyURL HostIP = %q", got)
	}
	cfg.ProxyHost = "proxy.internal"
	if got := cfg.DefaultProxyURL(); got != "http://proxy.internal:1080" {
		t.Fatalf("DefaultProxyURL ProxyHost = %q", got)
	}
	cfg.ProxyURLOverride = "http://override:3128"
	if got := cfg.DefaultProxyURL(); got != "http://override:3128" {
		t.Fatalf("DefaultProxyURL override = %q", got)
	}
}

func TestControlDialHost(t *testing.T) {
	cases := map[string]string{
		"":         "127.0.0.1",
		"0.0.0.0":  "127.0.0.1",
		"::":       "127.0.0.1",
		"10.0.0.5": "10.0.0.5",
	}
	for input, want := range cases {
		cfg := Config{ControlHost: input}
		if got := cfg.ControlDialHost(); got != want {
			t.Errorf("ControlDialHost(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestLoadFrontGrace(t *testing.T) {
	t.Setenv("FRONT_GRACE_S", "")
	if got := Load().FrontGrace; got != 45*time.Second {
		t.Fatalf("default FrontGrace = %s", got)
	}
	t.Setenv("FRONT_GRACE_S", "0")
	if got := Load().FrontGrace; got != 0 {
		t.Fatalf("FrontGrace=0 -> %s", got)
	}
	t.Setenv("FRONT_GRACE_S", "45")
	if got := Load().FrontGrace; got != 45*time.Second {
		t.Fatalf("FrontGrace=45 -> %s", got)
	}
}

func TestLoadProxyPassFromSecretFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "proxy-pass"), []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OC_STATE_DIR", dir)
	t.Setenv("PROXY_PASS", "")
	t.Setenv("WARP_PROXY_PASS", "")
	if got := Load().ProxyPass; got != "from-file" {
		t.Fatalf("ProxyPass = %q, want from-file", got)
	}
	t.Setenv("PROXY_PASS", "from-env")
	if got := Load().ProxyPass; got != "from-env" {
		t.Fatalf("ProxyPass env = %q, want from-env", got)
	}
}
