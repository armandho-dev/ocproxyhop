//go:build linux

package discovery

import (
	"encoding/binary"
	"net"
	"os"
	"strings"
)

// DefaultGateway returns the IPv4 default gateway of this container, which is
// the host on Docker's bridge networks. Empty when it cannot be determined.
func DefaultGateway() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		raw, err := hexUint32(fields[2])
		if err != nil || raw == 0 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, raw)
		return ip.String()
	}
	return ""
}

func hexUint32(s string) (uint32, error) {
	var v uint32
	for i := 0; i < len(s); i++ {
		v <<= 4
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			v |= uint32(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint32(c-'A') + 10
		default:
			return 0, os.ErrInvalid
		}
	}
	return v, nil
}
