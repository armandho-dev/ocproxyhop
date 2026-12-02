package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocproxyhop/internal/config"
)

func TestFindRouterPrefersNameAndImage(t *testing.T) {
	containers := []Container{
		{ID: "a", Names: []string{"/postgres"}, Image: "postgres:16", State: "running"},
		{ID: "b", Names: []string{"/9router-app"}, Image: "decolua/9router:latest", State: "running", Ports: []Port{{PrivatePort: 20128, Type: "tcp"}}},
		{ID: "c", Names: []string{"/ocproxyhop"}, Image: "ghcr.io/armandho-dev/ocproxyhop-proxy", State: "running"},
	}
	got := findRouter(containers, "9router")
	if got == nil || got.ID != "b" {
		t.Fatalf("findRouter = %+v, want container b", got)
	}
}

func TestFindRouterMatchesConfiguredName(t *testing.T) {
	containers := []Container{
		{ID: "a", Names: []string{"/router"}, Image: "custom/router", State: "running"},
		{ID: "b", Names: []string{"/other"}, Image: "other", State: "running"},
	}
	got := findRouter(containers, "/router")
	if got == nil || got.ID != "a" {
		t.Fatalf("findRouter = %+v, want container a", got)
	}
}

func TestFindRouterPrefersRunningOverStaleExactName(t *testing.T) {
	containers := []Container{
		{ID: "old", Names: []string{"/9router"}, Image: "decolua/9router:old", State: "exited"},
		{ID: "new", Names: []string{"/9router-new"}, Image: "decolua/9router:latest", State: "running"},
	}
	got := findRouter(containers, "9router")
	if got == nil || got.ID != "new" {
		t.Fatalf("findRouter = %+v, want running container new", got)
	}
}

func TestFindRouterIgnoresUnrelatedRunningContainer(t *testing.T) {
	containers := []Container{
		{ID: "router", Names: []string{"/9router"}, Image: "decolua/9router:latest", State: "exited"},
		{ID: "other", Names: []string{"/unrelated"}, Image: "nginx", State: "running"},
	}
	got := findRouter(containers, "9router")
	if got == nil || got.ID != "router" {
		t.Fatalf("findRouter = %+v, want stopped 9Router", got)
	}
}

func TestPublishedPort(t *testing.T) {
	ports := []Port{
		{PrivatePort: 1080, PublicPort: 1080, Type: "tcp"},
		{PrivatePort: 20128, PublicPort: 32000, Type: "tcp"},
	}
	if got := publishedPort(ports, 20128); got != 32000 {
		t.Fatalf("publishedPort = %d, want 32000", got)
	}
	if got := publishedPort(ports, 9999); got != 0 {
		t.Fatalf("publishedPort missing = %d, want 0", got)
	}
}

func TestIsUserDefined(t *testing.T) {
	for _, name := range []string{"bridge", "host", "none", "BRIDGE"} {
		if isUserDefined(name) {
			t.Errorf("isUserDefined(%q) = true", name)
		}
	}
	for _, name := range []string{"ai-net", "proxy-tier", "9router_default"} {
		if !isUserDefined(name) {
			t.Errorf("isUserDefined(%q) = false", name)
		}
	}
}

func TestFinishInfoAddsFallbacks(t *testing.T) {
	cfg := config.Config{
		RouterContainer: "9router",
		RouterPort:      20128,
		ProxyAlias:      "ocproxyhop",
		HostIP:          "192.0.2.10",
	}
	info := finishInfo(&Info{}, cfg)
	if !contains(info.ProxyHosts, "host.docker.internal") {
		t.Fatalf("proxy hosts missing host.docker.internal: %v", info.ProxyHosts)
	}
	if !contains(info.ProxyHosts, "172.17.0.1") {
		t.Fatalf("proxy hosts missing default bridge gateway: %v", info.ProxyHosts)
	}
	if !contains(info.ProxyHosts, "192.0.2.10") {
		t.Fatalf("proxy hosts missing HOST_IP: %v", info.ProxyHosts)
	}
	if !contains(info.RouterHosts, "host.docker.internal:20128") {
		t.Fatalf("router hosts missing host fallback: %v", info.RouterHosts)
	}
}

func TestDockerAccessHintIncludesSocketAndGID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "docker.sock")
	if err := os.WriteFile(path, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	hint := dockerAccessHint("unix://" + path)
	for _, want := range []string{path, "DOCKER_GID", "container uid="} {
		if !strings.Contains(hint, want) {
			t.Fatalf("hint %q missing %q", hint, want)
		}
	}
	if hint := dockerAccessHint("tcp://docker:2375"); hint != "" {
		t.Fatalf("tcp hint = %q, want empty", hint)
	}
}

func TestContainerJSONNetworks(t *testing.T) {
	raw := []byte(`{
		"Id":"abc",
		"Names":["/9router"],
		"NetworkSettings":{"Networks":{"ai-net":{
			"NetworkID":"net1","IPAddress":"172.20.0.2","Gateway":"172.20.0.1",
			"Aliases":["9router"]
		}}}
	}`)
	var c Container
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	ep, ok := c.NetworkSettings.Networks["ai-net"]
	if !ok || ep.Gateway != "172.20.0.1" {
		t.Fatalf("network endpoint = %+v", ep)
	}
}

func TestInspectShapedContainer(t *testing.T) {
	raw := []byte(`{
		"Id":"abc",
		"Name":"/9router",
		"State":{"Status":"running","Running":true},
		"NetworkSettings":{
			"Networks":{"ai-net":{"NetworkID":"net1","IPAddress":"172.20.0.2","Gateway":"172.20.0.1"}},
			"Ports":{"20128/tcp":[{"HostIp":"0.0.0.0","HostPort":"32000"}]}
		}
	}`)
	var c Container
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if string(c.State) != "running" {
		t.Fatalf("state = %q", c.State)
	}
	names := containerNames(&c)
	if len(names) != 1 || names[0] != "9router" {
		t.Fatalf("names = %v", names)
	}
	if got := publishedBindings(c.NetworkSettings.Ports, 20128); got != 32000 {
		t.Fatalf("published binding = %d", got)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// newDockerStub serves the two Docker endpoints used by ensureNetwork.
// connect is called for every POST /networks/net1/connect with the attempt
// number and the decoded aliases; it returns the HTTP status and error text.
func newDockerStub(t *testing.T, connect func(attempt int, aliases []string) (int, string), inspect func() Container) (*DockerClient, *int) {
	t.Helper()
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/networks/net1/connect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EndpointConfig struct {
				Aliases []string `json:"Aliases"`
			} `json:"EndpointConfig"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode connect body: %v", err)
		}
		calls++
		status, message := connect(calls, body.EndpointConfig.Aliases)
		if status >= 300 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/self/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(inspect())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &DockerClient{http: srv.Client(), base: srv.URL}, &calls
}

func TestEnsureNetworkAlreadyAttached(t *testing.T) {
	client, calls := newDockerStub(t,
		func(attempt int, aliases []string) (int, string) {
			return 500, "endpoint with name ocproxyhop already exists in network ai-net"
		},
		func() Container {
			c := Container{ID: "self", Name: "/ocproxyhop"}
			c.NetworkSettings.Networks = map[string]Endpoint{
				"ai-net": {NetworkID: "net1", Aliases: []string{"ocproxyhop"}},
			}
			return c
		})
	self := Container{ID: "self", Name: "/ocproxyhop"}
	attached, aliasOK, err := ensureNetwork(context.Background(), client, "net1", "ai-net", "self", "ocproxyhop", &self)
	if err != nil || !attached || !aliasOK {
		t.Fatalf("ensureNetwork = attached=%v aliasOK=%v err=%v", attached, aliasOK, err)
	}
	if *calls != 1 {
		t.Fatalf("connect calls = %d, want 1 (no retry when already attached)", *calls)
	}
}

func TestEnsureNetworkAliasConflictRetriesWithoutAlias(t *testing.T) {
	var gotAliases [][]string
	client, calls := newDockerStub(t,
		func(attempt int, aliases []string) (int, string) {
			gotAliases = append(gotAliases, aliases)
			if attempt == 1 {
				return 500, "endpoint with name ocproxyhop already exists in network ai-net"
			}
			return 204, ""
		},
		func() Container {
			return Container{ID: "self", Name: "/ocproxyhop-other"}
		})
	self := Container{ID: "self", Name: "/ocproxyhop-other"}
	attached, aliasOK, err := ensureNetwork(context.Background(), client, "net1", "ai-net", "self", "ocproxyhop", &self)
	if err != nil || !attached || aliasOK {
		t.Fatalf("ensureNetwork = attached=%v aliasOK=%v err=%v", attached, aliasOK, err)
	}
	if *calls != 2 {
		t.Fatalf("connect calls = %d, want 2", *calls)
	}
	if len(gotAliases) != 2 || len(gotAliases[0]) != 1 || len(gotAliases[1]) != 0 {
		t.Fatalf("alias attempts = %v, want first with alias and retry without", gotAliases)
	}
}

func TestEnsureNetworkAliasConflictStillUnattached(t *testing.T) {
	client, calls := newDockerStub(t,
		func(attempt int, aliases []string) (int, string) {
			return 500, "endpoint with name ocproxyhop already exists in network ai-net"
		},
		func() Container {
			return Container{ID: "self", Name: "/ocproxyhop-other"}
		})
	self := Container{ID: "self", Name: "/ocproxyhop-other"}
	attached, aliasOK, err := ensureNetwork(context.Background(), client, "net1", "ai-net", "self", "ocproxyhop", &self)
	if err == nil || attached || aliasOK {
		t.Fatalf("ensureNetwork = attached=%v aliasOK=%v err=%v, want failure", attached, aliasOK, err)
	}
	if *calls != 2 {
		t.Fatalf("connect calls = %d, want 2", *calls)
	}
}

func TestEnsureNetworkFreshConnect(t *testing.T) {
	client, calls := newDockerStub(t,
		func(attempt int, aliases []string) (int, string) {
			return 204, ""
		},
		func() Container {
			return Container{ID: "self", Name: "/ocproxyhop"}
		})
	self := Container{ID: "self", Name: "/ocproxyhop"}
	attached, aliasOK, err := ensureNetwork(context.Background(), client, "net1", "ai-net", "self", "ocproxyhop", &self)
	if err != nil || !attached || !aliasOK {
		t.Fatalf("ensureNetwork = attached=%v aliasOK=%v err=%v", attached, aliasOK, err)
	}
	if *calls != 1 {
		t.Fatalf("connect calls = %d, want 1", *calls)
	}
}
