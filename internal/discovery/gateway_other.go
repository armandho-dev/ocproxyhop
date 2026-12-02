//go:build !linux

package discovery

// DefaultGateway is only implemented on Linux (containers). Other platforms
// fall back to host.docker.internal and explicit HOST_IP candidates.
func DefaultGateway() string { return "" }
