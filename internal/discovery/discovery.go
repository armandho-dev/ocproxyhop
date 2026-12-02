package discovery

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"ocproxyhop/internal/config"
)

// Info is the result of best-effort Docker discovery. A nil or empty Info is
// valid: the caller falls back to host-port candidates.
type Info struct {
	DockerAvailable     bool
	Router              *Container
	RouterName          string
	RouterNames         []string
	RouterGateways      []string
	RouterPublishedPort int
	SharedNetworks      []string
	SelfID              string
	SelfName            string
	SelfIPs             []string
	ProxyHosts          []string
	RouterHosts         []string
	Notes               []string
}

// Discover inspects Docker, finds 9Router, and attaches this container to
// 9Router's user-defined network when possible. It never returns an error:
// discovery is an optimization, not a hard dependency.
func Discover(ctx context.Context, cfg config.Config) *Info {
	info := &Info{}
	if !cfg.DockerDiscovery {
		info.Notes = append(info.Notes, "Docker discovery disabled (DOCKER_DISCOVERY=false)")
		return finishInfo(info, cfg)
	}

	client, err := NewDockerClient(cfg.DockerHost)
	if err != nil {
		info.Notes = append(info.Notes, "Docker client: "+err.Error())
		return finishInfo(info, cfg)
	}
	containers, err := client.ListContainers(ctx)
	if err != nil {
		info.Notes = append(info.Notes, "Docker list: "+err.Error())
		if hint := dockerAccessHint(cfg.DockerHost); hint != "" {
			info.Notes = append(info.Notes, hint)
		}
		return finishInfo(info, cfg)
	}
	info.DockerAvailable = true

	router := findRouter(containers, cfg.RouterContainer)
	if router == nil {
		info.Notes = append(info.Notes, fmt.Sprintf("9Router container %q not found", cfg.RouterContainer))
		return finishInfo(info, cfg)
	}
	info.RouterPublishedPort = publishedPort(router.Ports, cfg.RouterPort)
	inspected, err := client.InspectContainer(ctx, router.ID)
	if err != nil {
		info.Notes = append(info.Notes, "inspect 9Router: "+err.Error())
		return finishInfo(info, cfg)
	}
	router = &inspected
	info.Router = router
	info.RouterNames = containerNames(router)
	if len(info.RouterNames) > 0 {
		info.RouterName = info.RouterNames[0]
	}
	if info.RouterPublishedPort == 0 {
		info.RouterPublishedPort = publishedBindings(router.NetworkSettings.Ports, cfg.RouterPort)
	}

	selfID, selfName, self := findSelf(ctx, client, containers)
	info.SelfID = selfID
	info.SelfName = selfName

	shared := false
	aliasShared := false
	if selfID != "" {
		for name, ep := range router.NetworkSettings.Networks {
			if !isUserDefined(name) || ep.NetworkID == "" {
				continue
			}
			attached, aliasOK, err := ensureNetwork(ctx, client, ep.NetworkID, name, selfID, cfg.ProxyAlias, &self)
			if err != nil {
				info.Notes = append(info.Notes, fmt.Sprintf("attach network %s: %v", name, err))
				continue
			}
			if !attached {
				info.Notes = append(info.Notes, fmt.Sprintf("attach network %s: container is not attached", name))
				continue
			}
			shared = true
			aliasShared = aliasShared || aliasOK
			info.SharedNetworks = append(info.SharedNetworks, name)
			if aliasOK {
				log.Printf("[discovery] attached %s to 9Router network %s (alias %s)", selfName, name, cfg.ProxyAlias)
			} else {
				log.Printf("[discovery] attached %s to 9Router network %s (alias %s unavailable)", selfName, name, cfg.ProxyAlias)
			}
		}

		// If 9Router only lives on Docker's default bridge, DNS by name is
		// unavailable. Create a dedicated user-defined network and connect
		// both containers; this changes runtime attachment only, not the
		// 9Router compose file.
		if !shared {
			netName := "ocproxyhop-net"
			networkID, err := client.CreateNetwork(ctx, netName)
			if err != nil {
				if nets, listErr := client.ListNetworks(ctx); listErr == nil {
					for _, n := range nets {
						if n.Name == netName {
							networkID = n.ID
							break
						}
					}
				}
			}
			if networkID != "" {
				selfOK, aliasOK, selfErr := ensureNetwork(ctx, client, networkID, netName, selfID, cfg.ProxyAlias, &self)
				routerOK := false
				var routerErr error
				if selfErr == nil && selfOK {
					routerOK, _, routerErr = ensureNetwork(ctx, client, networkID, netName, router.ID, "", router)
				}
				switch {
				case selfErr != nil:
					info.Notes = append(info.Notes, "attach self to "+netName+": "+selfErr.Error())
				case !selfOK:
					info.Notes = append(info.Notes, "attach self to "+netName+": container is not attached")
				case routerErr != nil:
					info.Notes = append(info.Notes, "attach 9Router to "+netName+": "+routerErr.Error())
				case !routerOK:
					info.Notes = append(info.Notes, "attach 9Router to "+netName+": container is not attached")
				default:
					shared = true
					aliasShared = aliasShared || aliasOK
					info.SharedNetworks = append(info.SharedNetworks, netName)
					log.Printf("[discovery] using shared network %s (9Router + proxy attached)", netName)
				}
			} else if err != nil {
				info.Notes = append(info.Notes, "create shared network: "+err.Error())
			}
		}

		if self, err = client.InspectContainer(ctx, selfID); err != nil {
			info.Notes = append(info.Notes, "inspect self after attach: "+err.Error())
		}
		if shared {
			if refreshed, err := client.InspectContainer(ctx, router.ID); err != nil {
				info.Notes = append(info.Notes, "inspect 9Router after attach: "+err.Error())
			} else {
				router = &refreshed
				info.Router = router
				info.RouterNames = containerNames(router)
				if len(info.RouterNames) > 0 {
					info.RouterName = info.RouterNames[0]
				}
			}
		}
	}

	info.SelfIPs = endpointIPs(self.NetworkSettings.Networks)
	for _, ep := range router.NetworkSettings.Networks {
		if ep.Gateway != "" {
			info.RouterGateways = append(info.RouterGateways, ep.Gateway)
		}
	}
	info.RouterGateways = unique(info.RouterGateways)

	// Proxy URL candidates, in preference order.
	if shared {
		if aliasShared {
			info.ProxyHosts = append(info.ProxyHosts, cfg.ProxyAlias)
		}
		if info.SelfName != "" {
			info.ProxyHosts = append(info.ProxyHosts, info.SelfName)
		}
	}
	info.ProxyHosts = append(info.ProxyHosts, info.SelfIPs...)
	info.ProxyHosts = append(info.ProxyHosts, info.RouterGateways...)
	info.ProxyHosts = unique(info.ProxyHosts)

	// 9Router API candidates, in preference order.
	if shared {
		info.RouterHosts = append(info.RouterHosts, info.RouterNames...)
	}
	for _, gw := range info.RouterGateways {
		if info.RouterPublishedPort > 0 {
			info.RouterHosts = append(info.RouterHosts, gw+":"+strconv.Itoa(info.RouterPublishedPort))
		}
	}
	if info.RouterPublishedPort > 0 {
		info.RouterHosts = append(info.RouterHosts, "host.docker.internal:"+strconv.Itoa(info.RouterPublishedPort))
		if cfg.HostIP != "" {
			info.RouterHosts = append(info.RouterHosts, cfg.HostIP+":"+strconv.Itoa(info.RouterPublishedPort))
		}
		info.RouterHosts = append(info.RouterHosts, "127.0.0.1:"+strconv.Itoa(info.RouterPublishedPort))
	}
	info.RouterHosts = unique(info.RouterHosts)
	return finishInfo(info, cfg)
}

// finishInfo appends fallbacks that work even when the Docker socket is not
// available: this container's own IPv4s, the host via the default gateway,
// Docker's default bridge gateway, and host.docker.internal.
func finishInfo(info *Info, cfg config.Config) *Info {
	info.ProxyHosts = append(info.ProxyHosts, localIPv4s()...)
	if gw := DefaultGateway(); gw != "" {
		info.ProxyHosts = append(info.ProxyHosts, gw)
	}
	info.ProxyHosts = append(info.ProxyHosts, "172.17.0.1", "host.docker.internal")
	if cfg.HostIP != "" {
		info.ProxyHosts = append(info.ProxyHosts, cfg.HostIP)
	}
	info.ProxyHosts = unique(info.ProxyHosts)
	if len(info.ProxyHosts) == 0 {
		info.ProxyHosts = []string{cfg.ProxyAlias, "host.docker.internal"}
	}

	if len(info.RouterHosts) == 0 {
		port := strconv.Itoa(cfg.RouterPort)
		info.RouterHosts = []string{
			cfg.RouterContainer,
			"host.docker.internal:" + port,
			"127.0.0.1:" + port,
		}
	}
	info.RouterHosts = unique(info.RouterHosts)
	return info
}

// dockerAccessHint explains why the Docker socket may be unusable. The
// container runs as an unprivileged user, so the socket's group must be added
// with group_add (DOCKER_GID). Printing both GIDs turns an opaque "permission
// denied" into an actionable configuration error.
func dockerAccessHint(host string) string {
	if !strings.HasPrefix(host, "unix://") {
		return ""
	}
	path := strings.TrimPrefix(host, "unix://")
	if path == "" {
		path = "/var/run/docker.sock"
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Sprintf("Docker socket %s: %v (mount /var/run/docker.sock into the container)", path, err)
	}
	uid, gid, ownerOK := fileOwner(info)
	groups, _ := os.Getgroups()
	hint := fmt.Sprintf("Docker socket %s mode=%s", path, info.Mode())
	if ownerOK {
		hint += fmt.Sprintf(" uid=%d gid=%d", uid, gid)
	}
	hint += fmt.Sprintf("; container uid=%d gid=%d groups=%v", os.Getuid(), os.Getgid(), groups)
	if ownerOK {
		hint += fmt.Sprintf("; set DOCKER_GID=%d in .env and recreate the container if access is denied", gid)
	} else {
		hint += "; set DOCKER_GID to the socket's group if access is denied"
	}
	return hint
}

func localIPv4s() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ip.String())
	}
	return out
}

func findRouter(containers []Container, want string) *Container {
	want = strings.TrimPrefix(strings.TrimSpace(want), "/")
	var best *Container
	bestScore := 0
	for i := range containers {
		c := &containers[i]
		names := containerNames(c)
		score := 0
		for _, n := range names {
			if n == want {
				score += 100
			}
			if strings.Contains(strings.ToLower(n), "9router") {
				score += 50
			}
		}
		if strings.Contains(strings.ToLower(c.Image), "9router") {
			score += 40
		}
		if svc := c.Labels["com.docker.compose.service"]; strings.Contains(strings.ToLower(svc), "9router") {
			score += 30
		}
		if hasPort(c.Ports, 20128) {
			score += 20
		}
		// A running 9Router must beat a stale stopped container that
		// happens to carry the exact name. Only boost containers that
		// already look like 9Router; otherwise an unrelated running
		// container would beat a stopped exact-name match.
		if score > 0 && strings.EqualFold(string(c.State), "running") {
			score += 200
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	return best
}

func findSelf(ctx context.Context, client *DockerClient, containers []Container) (string, string, Container) {
	hostname, _ := os.Hostname()
	hostname = strings.TrimSpace(hostname)
	if hostname != "" {
		if c, err := client.InspectContainer(ctx, url.PathEscape(hostname)); err == nil {
			names := containerNames(&c)
			name := hostname
			if len(names) > 0 {
				name = names[0]
			}
			return c.ID, name, c
		}
	}
	for i := range containers {
		c := &containers[i]
		names := containerNames(c)
		for _, n := range names {
			if n == hostname || strings.HasPrefix(c.ID, hostname) {
				return c.ID, n, *c
			}
		}
	}
	return "", "", Container{}
}

func publishedPort(ports []Port, private int) int {
	for _, p := range ports {
		if p.PrivatePort == private && strings.EqualFold(p.Type, "tcp") && p.PublicPort > 0 {
			return p.PublicPort
		}
	}
	return 0
}

func publishedBindings(bindings map[string][]Binding, private int) int {
	for _, binding := range bindings[strconv.Itoa(private)+"/tcp"] {
		if port, err := strconv.Atoi(binding.HostPort); err == nil && port > 0 {
			return port
		}
	}
	return 0
}

func hasPort(ports []Port, private int) bool {
	for _, p := range ports {
		if p.PrivatePort == private {
			return true
		}
	}
	return false
}

func isUserDefined(name string) bool {
	switch strings.ToLower(name) {
	case "host", "none", "bridge":
		return false
	default:
		return true
	}
}

func isAlreadyConnected(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "already connected") ||
		strings.Contains(msg, "endpoint with name")
}

// ensureNetwork attaches containerID to a network and verifies the result.
// Docker reports an alias collision with another container as "endpoint with
// name ... already exists", so a connect error alone cannot distinguish
// "already attached" from "alias taken". When the alias is taken, retry
// without it: the container name and its IP remain valid candidates.
func ensureNetwork(ctx context.Context, client *DockerClient, networkID, networkName, containerID, alias string, cached *Container) (bool, bool, error) {
	var aliases []string
	if alias != "" {
		aliases = []string{alias}
	}
	err := client.ConnectNetwork(ctx, networkID, containerID, aliases)
	if err == nil {
		return true, alias != "", nil
	}
	if !isAlreadyConnected(err) {
		return false, false, err
	}
	if ep, ok := networkEndpoint(ctx, client, containerID, networkName, cached); ok {
		return true, endpointHasAlias(ep, alias, cached), nil
	}
	if alias == "" {
		return false, false, err
	}
	log.Printf("[discovery] network %s: alias %q is taken, retrying without it", networkName, alias)
	if retryErr := client.ConnectNetwork(ctx, networkID, containerID, nil); retryErr != nil {
		if isAlreadyConnected(retryErr) {
			if ep, ok := networkEndpoint(ctx, client, containerID, networkName, cached); ok {
				return true, endpointHasAlias(ep, alias, cached), nil
			}
		}
		return false, false, retryErr
	}
	return true, false, nil
}

// networkEndpoint returns the container's endpoint on a network, inspecting
// the container when the cached copy does not have it yet.
func networkEndpoint(ctx context.Context, client *DockerClient, id, name string, cached *Container) (Endpoint, bool) {
	if cached != nil {
		if ep, ok := cached.NetworkSettings.Networks[name]; ok {
			return ep, true
		}
	}
	inspected, err := client.InspectContainer(ctx, id)
	if err != nil {
		return Endpoint{}, false
	}
	if cached != nil {
		*cached = inspected
	}
	ep, ok := inspected.NetworkSettings.Networks[name]
	return ep, ok
}

func endpointHasAlias(ep Endpoint, alias string, container *Container) bool {
	if alias == "" {
		return false
	}
	if container != nil {
		for _, name := range containerNames(container) {
			if name == alias {
				return true
			}
		}
	}
	for _, name := range ep.Aliases {
		if name == alias {
			return true
		}
	}
	return false
}

func endpointIPs(networks map[string]Endpoint) []string {
	var out []string
	for _, ep := range networks {
		if ep.IPAddress != "" {
			out = append(out, ep.IPAddress)
		}
	}
	return unique(out)
}

func cleanNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimPrefix(strings.TrimSpace(n), "/")
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// containerNames returns names from either the list (Names) or inspect (Name)
// response shape.
func containerNames(c *Container) []string {
	out := cleanNames(c.Names)
	if name := strings.TrimPrefix(strings.TrimSpace(c.Name), "/"); name != "" {
		out = append(out, name)
	}
	return unique(out)
}

func unique(values []string) []string {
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

// ResolveHost returns an IP for host when possible, else the host itself.
func ResolveHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	addrs, err := net.LookupHost(host)
	if err == nil && len(addrs) > 0 {
		return addrs[0]
	}
	return host
}
