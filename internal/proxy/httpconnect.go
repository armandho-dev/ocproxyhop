package proxy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
)

type httpAuth struct {
	user string
	pass string
	ok   bool
}

func (f *Front) handleHTTPConnect(conn net.Conn, br *bufio.Reader) {
	// A wreq/undici client may send CONNECT without credentials first and
	// retry the same connection after a 407. Keep reading the next request
	// instead of closing, otherwise 9Router reports "proxy authorization
	// required" even though the password is correct.
	for attempt := 0; attempt < 3; attempt++ {
		head, err := readHTTPHead(br)
		if err != nil {
			if len(head) == 0 {
				return
			}
		}
		method, host, port, auth, err := parseHTTPConnect(head)
		if err != nil || !strings.EqualFold(method, "CONNECT") {
			writeHTTPStatus(conn, 405, "Method Not Allowed")
			return
		}
		if !f.authOK(auth.user, auth.pass) {
			writeHTTPStatus(conn, 407, "Proxy Authentication Required")
			continue
		}
		upstream, err := f.connectUpstream(host, port)
		if err != nil {
			log.Printf("[front] CONNECT %s:%d failed: %v", host, port, err)
			writeHTTPStatus(conn, 502, "Bad Gateway")
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = upstream.Close()
			return
		}
		f.relay(&bufferedConn{Conn: conn, r: br}, upstream)
		return
	}
}

func readHTTPHead(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for len(buf) < 16*1024 {
		line, err := br.ReadBytes('\n')
		if len(buf)+len(line) > 16*1024 {
			return nil, errors.New("HTTP header too large")
		}
		buf = append(buf, line...)
		if bytes.HasSuffix(buf, []byte("\r\n\r\n")) || bytes.HasSuffix(buf, []byte("\n\n")) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return nil, errors.New("HTTP header too large")
}

func parseHTTPConnect(head []byte) (method, host string, port int, auth httpAuth, err error) {
	text := string(head)
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return "", "", 0, auth, errors.New("empty request")
	}
	first := strings.Fields(strings.TrimRight(lines[0], "\r"))
	if len(first) < 2 {
		return "", "", 0, auth, errors.New("malformed request line")
	}
	method = first[0]
	host, port, err = parseHostPort(first[1], 443)
	if err != nil {
		return method, "", 0, auth, err
	}
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			continue
		}
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(strings.ToLower(value), "basic ") {
			continue
		}
		decoded, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(value[6:]))
		if decodeErr != nil {
			continue
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if ok {
			auth = httpAuth{user: user, pass: pass, ok: true}
		}
	}
	return method, host, port, auth, nil
}

func writeHTTPStatus(conn net.Conn, code int, text string) {
	extra := ""
	if code == 407 {
		extra = "Proxy-Authenticate: Basic realm=\"ocproxyhop\"\r\n"
	}
	_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\n\r\n", code, text, extra))
}

// httpConnectUpstream performs CONNECT through an upstream HTTP proxy.
func httpConnectUpstream(conn net.Conn, host string, port int, user, password string) (net.Conn, error) {
	br := bufio.NewReader(conn)
	target := formatHostPort(host, port)
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if user != "" {
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	head, err := readHTTPHead(br)
	if err != nil {
		return nil, err
	}
	statusLine := strings.SplitN(string(head), "\n", 2)[0]
	parts := strings.Fields(strings.TrimRight(statusLine, "\r"))
	if len(parts) < 2 || parts[1] != "200" {
		return nil, fmt.Errorf("upstream HTTP CONNECT failed: %s", strings.TrimSpace(statusLine))
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

func formatHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}
