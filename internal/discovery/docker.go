// Package discovery finds 9Router's Docker container and the network paths
// that make the proxy reachable without editing the 9Router stack.
package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Container is the subset of Docker's container JSON we need. It is used for
// both /containers/json (Names, State string, Ports list) and
// /containers/{id}/json (Name, State object, NetworkSettings.Ports).
type Container struct {
	ID              string            `json:"Id"`
	Names           []string          `json:"Names"`
	Name            string            `json:"Name"`
	Image           string            `json:"Image"`
	State           ContainerState    `json:"State"`
	Ports           []Port            `json:"Ports"`
	Labels          map[string]string `json:"Labels"`
	NetworkSettings struct {
		Networks map[string]Endpoint  `json:"Networks"`
		Ports    map[string][]Binding `json:"Ports"`
	} `json:"NetworkSettings"`
}

// ContainerState accepts both the list form ("running") and the inspect form
// ({"Status":"running"}).
type ContainerState string

func (s *ContainerState) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		*s = ContainerState(text)
		return nil
	}
	var obj struct {
		Status string `json:"Status"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*s = ContainerState(obj.Status)
	return nil
}

// Binding is one published port in NetworkSettings.Ports.
type Binding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// Port is a Docker port mapping.
type Port struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

// Endpoint is one container attachment to a Docker network.
type Endpoint struct {
	NetworkID string   `json:"NetworkID"`
	IPAddress string   `json:"IPAddress"`
	Gateway   string   `json:"Gateway"`
	Aliases   []string `json:"Aliases"`
}

// DockerClient is a tiny Docker Engine API client. It only uses the endpoints
// needed for discovery and network attachment, which keeps the container free
// of third-party dependencies.
type DockerClient struct {
	http *http.Client
	base string
}

// NewDockerClient parses DOCKER_HOST and returns a client. Supported forms:
// unix:///path, tcp://host:port, http://host:port.
func NewDockerClient(host string) (*DockerClient, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	switch {
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		if path == "" {
			path = "/var/run/docker.sock"
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		}
		return &DockerClient{http: &http.Client{Transport: tr, Timeout: 15 * time.Second}, base: "http://docker"}, nil
	case strings.HasPrefix(host, "tcp://"):
		return newTCPDockerClient("http://" + strings.TrimPrefix(host, "tcp://"))
	case strings.HasPrefix(host, "http://"), strings.HasPrefix(host, "https://"):
		return newTCPDockerClient(host)
	default:
		return nil, fmt.Errorf("unsupported DOCKER_HOST %q", host)
	}
}

func newTCPDockerClient(base string) (*DockerClient, error) {
	return &DockerClient{http: &http.Client{Timeout: 15 * time.Second}, base: strings.TrimRight(base, "/")}, nil
}

func (c *DockerClient) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return nil
}

// APIError is a non-2xx Docker API response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("docker api http=%d body=%s", e.Status, e.Body)
}

// ListContainers returns all containers, running or not.
func (c *DockerClient) ListContainers(ctx context.Context) ([]Container, error) {
	var out []Container
	if err := c.do(ctx, http.MethodGet, "/containers/json?all=1", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// InspectContainer returns the full container record.
func (c *DockerClient) InspectContainer(ctx context.Context, id string) (Container, error) {
	var out Container
	if err := c.do(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &out); err != nil {
		return Container{}, err
	}
	return out, nil
}

// ConnectNetwork attaches container to a network with optional DNS aliases.
// Already-connected errors are ignored by the caller.
func (c *DockerClient) ConnectNetwork(ctx context.Context, networkID, containerID string, aliases []string) error {
	body := map[string]any{
		"Container": containerID,
		"EndpointConfig": map[string]any{
			"Aliases": aliases,
		},
	}
	return c.do(ctx, http.MethodPost, "/networks/"+networkID+"/connect", body, nil)
}

// CreateNetwork creates a user-defined bridge network. CheckDuplicate makes
// concurrent starts idempotent.
func (c *DockerClient) CreateNetwork(ctx context.Context, name string) (string, error) {
	var out struct {
		ID string `json:"Id"`
	}
	err := c.do(ctx, http.MethodPost, "/networks/create", map[string]any{
		"Name":           name,
		"Driver":         "bridge",
		"CheckDuplicate": true,
	}, &out)
	if err != nil {
		// Docker returns 409 when the network already exists. The caller can
		// list networks to find the id; keep the error for diagnostics.
		return "", err
	}
	return out.ID, nil
}

// ListNetworks returns all networks (used to find proxy-tier or an existing
// user-defined network after a duplicate-create error).
func (c *DockerClient) ListNetworks(ctx context.Context) ([]Network, error) {
	var out []Network
	if err := c.do(ctx, http.MethodGet, "/networks", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Network is the subset of Docker network JSON used by discovery.
type Network struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Driver string `json:"Driver"`
	Scope  string `json:"Scope"`
}
