package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

func (f *Front) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	head, err := readFull(br, 2)
	if err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	if f.cfg.AuthUser != "" {
		if !containsByte(methods, 0x02) {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x02})
		if !f.readSOCKS5Auth(conn, br) {
			return
		}
	} else {
		if !containsByte(methods, 0x00) {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

	req, err := readFull(br, 4)
	if err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		replySOCKS5(conn, 0x07)
		return
	}
	host, err := readSOCKS5Host(br, req[3])
	if err != nil {
		replySOCKS5(conn, 0x08)
		return
	}
	portBytes, err := readFull(br, 2)
	if err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))

	upstream, err := f.connectUpstream(host, port)
	if err != nil {
		replySOCKS5(conn, 0x05)
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	f.relay(&bufferedConn{Conn: conn, r: br}, upstream)
}

func (f *Front) readSOCKS5Auth(conn net.Conn, br *bufio.Reader) bool {
	head, err := readFull(br, 2)
	if err != nil || head[0] != 0x01 {
		return false
	}
	userBytes, err := readFull(br, int(head[1]))
	if err != nil {
		return false
	}
	plen, err := readFull(br, 1)
	if err != nil {
		return false
	}
	passBytes, err := readFull(br, int(plen[0]))
	if err != nil {
		return false
	}
	if !f.authOK(string(userBytes), string(passBytes)) {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, _ = conn.Write([]byte{0x01, 0x00})
	return true
}

func readSOCKS5Host(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b, err := readFull(br, 4)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l, err := readFull(br, 1)
		if err != nil {
			return "", err
		}
		b, err := readFull(br, int(l[0]))
		if err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		b, err := readFull(br, 16)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("unknown ATYP %d", atyp)
	}
}

func containsByte(values []byte, want byte) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// socks5ConnectUpstream performs a SOCKS5 CONNECT to host:port through an
// upstream proxy. Domain names are passed through (socks5h semantics).
func socks5ConnectUpstream(conn net.Conn, host string, port int, user, password string) error {
	if user != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
		resp, err := readFull(conn, 2)
		if err != nil {
			return err
		}
		switch resp[1] {
		case 0x02:
			if len(user) > 255 || len(password) > 255 {
				return errors.New("upstream SOCKS5 credentials too long")
			}
			msg := []byte{0x01, byte(len(user))}
			msg = append(msg, user...)
			msg = append(msg, byte(len(password)))
			msg = append(msg, password...)
			if _, err := conn.Write(msg); err != nil {
				return err
			}
			auth, err := readFull(conn, 2)
			if err != nil {
				return err
			}
			if auth[0] != 0x01 || auth[1] != 0x00 {
				return errors.New("upstream SOCKS5 auth failed")
			}
		case 0x00:
			// no auth
		default:
			return fmt.Errorf("upstream SOCKS5 rejected auth methods: %x", resp)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
		resp, err := readFull(conn, 2)
		if err != nil {
			return err
		}
		if resp[1] != 0x00 {
			return fmt.Errorf("upstream SOCKS5 rejected no-auth: %x", resp)
		}
	}

	msg := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		msg = append(msg, 0x01)
		msg = append(msg, ip.To4()...)
	case ip != nil && ip.To16() != nil:
		msg = append(msg, 0x04)
		msg = append(msg, ip.To16()...)
	default:
		if len(host) > 255 {
			return errors.New("target hostname too long")
		}
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	msg = append(msg, p[:]...)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	head, err := readFull(conn, 4)
	if err != nil {
		return err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("upstream SOCKS5 CONNECT failed, reply=%d", head[1])
	}
	switch head[3] {
	case 0x01:
		_, err = readFull(conn, 4+2)
	case 0x03:
		l, e := readFull(conn, 1)
		if e != nil {
			return e
		}
		_, err = readFull(conn, int(l[0])+2)
	case 0x04:
		_, err = readFull(conn, 16+2)
	default:
		return fmt.Errorf("upstream SOCKS5 unknown ATYP %d", head[3])
	}
	return err
}

// parseHostPort parses host:port, [v6]:port, or a bare host with a default.
func parseHostPort(target string, defaultPort int) (string, int, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, errors.New("empty target")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err == nil {
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", target)
		}
		return host, port, nil
	}
	if defaultPort > 0 {
		return strings.Trim(target, "[]"), defaultPort, nil
	}
	return "", 0, fmt.Errorf("target %q has no port", target)
}
