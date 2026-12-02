package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// startSOCKS5Upstream is a minimal no-auth SOCKS5 proxy used as the egress
// behind the front proxy.
func startSOCKS5Upstream(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5Upstream(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func serveSOCKS5Upstream(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	head, err := readN(br, 2)
	if err != nil || head[0] != 5 {
		return
	}
	methods, err := readN(br, int(head[1]))
	if err != nil {
		return
	}
	_ = methods
	_, _ = c.Write([]byte{5, 0})
	req, err := readN(br, 4)
	if err != nil || req[1] != 1 {
		return
	}
	host, err := readSocksHost(br, req[3])
	if err != nil {
		return
	}
	p, err := readN(br, 2)
	if err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(p))
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(target, br) }()
	_, _ = io.Copy(c, target)
}

func readSocksHost(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b, err := readN(r, 4)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3:
		l, err := readN(r, 1)
		if err != nil {
			return "", err
		}
		b, err := readN(r, int(l[0]))
		if err != nil {
			return "", err
		}
		return string(b), nil
	case 4:
		b, err := readN(r, 16)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", io.ErrUnexpectedEOF
	}
}

func readN(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func newTestFront(t *testing.T, upstream string) (string, context.CancelFunc) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "missing-upstreams.json"),
		filepath.Join(dir, "missing-state.json"),
		[]Upstream{{Kind: "socks5", Host: host, Port: port, Label: "test"}})
	front := NewFront(FrontConfig{
		AuthUser:    "user",
		AuthPass:    "pass",
		DialTimeout: 2 * time.Second,
		IdleTimeout: 5 * time.Second,
	}, store)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = front.Serve(ctx, ln) }()
	return ln.Addr().String(), cancel
}

// reserveAddr returns a loopback address that was free a moment ago. Tests use
// it to start a listener only after the front proxy has already tried once.
func reserveAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func writeStoreFiles(t *testing.T, upstreamAddr, health string) (string, string) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	upstreamsPath := filepath.Join(dir, "upstreams.json")
	statePath := filepath.Join(dir, "egress-state.json")
	doc, err := json.Marshal(UpstreamsDoc{
		Mode: "masque",
		Providers: map[string]Provider{
			"masque": {Upstreams: []Upstream{{
				Kind: "socks5", Host: host, Port: port, Label: "masque-1",
			}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstreamsPath, doc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeStoreHealth(statePath, health); err != nil {
		t.Fatal(err)
	}
	return upstreamsPath, statePath
}

func writeStoreHealth(path, health string) error {
	doc, err := json.Marshal(EgressState{
		ActiveProvider: "masque",
		Health:         health,
		Epoch:          1,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(path, doc, 0o644)
}

func startFileFront(t *testing.T, upstreamsPath, statePath string, grace time.Duration) (string, context.CancelFunc) {
	t.Helper()
	store := NewStore(upstreamsPath, statePath, nil)
	front := NewFront(FrontConfig{
		AuthUser:    "user",
		AuthPass:    "pass",
		DialTimeout: 500 * time.Millisecond,
		IdleTimeout: 5 * time.Second,
		GraceWindow: grace,
	}, store)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = front.Serve(ctx, ln) }()
	return ln.Addr().String(), cancel
}

func socks5Handshake(t *testing.T, conn net.Conn, target string) {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	resp, err := readN(conn, 2)
	if err != nil || resp[0] != 5 || resp[1] != 2 {
		t.Fatalf("method reply = %v, %v", resp, err)
	}
	if _, err := conn.Write([]byte{1, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'}); err != nil {
		t.Fatal(err)
	}
	auth, err := readN(conn, 2)
	if err != nil || auth[1] != 0 {
		t.Fatalf("auth reply = %v, %v", auth, err)
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	msg := []byte{5, 1, 0, 1}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("test target must be IPv4: %s", host)
	}
	msg = append(msg, ip...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	msg = append(msg, p[:]...)
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply, err := readN(conn, 4)
	if err != nil || reply[1] != 0 {
		t.Fatalf("connect reply = %v, %v", reply, err)
	}
	switch reply[3] {
	case 1:
		_, _ = readN(conn, 6)
	case 3:
		l, _ := readN(conn, 1)
		_, _ = readN(conn, int(l[0])+2)
	case 4:
		_, _ = readN(conn, 18)
	}
}

func TestSOCKS5FrontToUpstream(t *testing.T) {
	echoAddr, stopEcho := startEcho(t)
	defer stopEcho()
	upstreamAddr, stopUpstream := startSOCKS5Upstream(t)
	defer stopUpstream()
	frontAddr, cancel := newTestFront(t, upstreamAddr)
	defer cancel()

	conn, err := net.Dial("tcp", frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	socks5Handshake(t, conn, echoAddr)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := readN(conn, 4)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func readHTTPTestHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var b strings.Builder
	for {
		line, err := br.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			t.Fatalf("read HTTP head: %v (%q)", err, b.String())
		}
		if line == "\r\n" {
			return b.String()
		}
	}
}

func TestHTTPConnectAuthRetry(t *testing.T) {
	echoAddr, stopEcho := startEcho(t)
	defer stopEcho()
	upstreamAddr, stopUpstream := startSOCKS5Upstream(t)
	defer stopUpstream()
	frontAddr, cancel := newTestFront(t, upstreamAddr)
	defer cancel()

	conn, err := net.Dial("tcp", frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	// First attempt without credentials must get 407, and the same
	// connection must accept a retry with credentials.
	if _, err := io.WriteString(conn, "CONNECT "+echoAddr+" HTTP/1.1\r\nHost: "+echoAddr+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if head := readHTTPTestHead(t, br); !strings.Contains(head, "407") {
		t.Fatalf("expected 407, got %q", head)
	}

	token := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if _, err := io.WriteString(conn, "CONNECT "+echoAddr+" HTTP/1.1\r\nHost: "+echoAddr+
		"\r\nProxy-Authorization: Basic "+token+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if head := readHTTPTestHead(t, br); !strings.Contains(head, "200") {
		t.Fatalf("expected 200, got %q", head)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	got, err := readN(br, 4)
	if err != nil || string(got) != "pong" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestSOCKS5FailsClosedWithoutUpstream(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "none.json"), filepath.Join(dir, "none-state.json"), nil)
	front := NewFront(FrontConfig{AuthUser: "u", AuthPass: "p"}, store)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = front.Serve(ctx, ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := readN(conn, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{1, 1, 'u', 1, 'p'}); err != nil {
		t.Fatal(err)
	}
	if _, err := readN(conn, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	reply, err := readN(conn, 10)
	if err != nil {
		t.Fatal(err)
	}
	if reply[1] != 5 {
		t.Fatalf("expected general failure, got %v", reply)
	}
}

func TestFrontGraceWaitsForEgressRotation(t *testing.T) {
	echoAddr, stopEcho := startEcho(t)
	defer stopEcho()
	upstreamAddr := reserveAddr(t)
	upstreamsPath, statePath := writeStoreFiles(t, upstreamAddr, "degraded")
	frontAddr, cancel := startFileFront(t, upstreamsPath, statePath, 3*time.Second)
	defer cancel()

	// Simulate the end of a hop: the listener appears and health flips to
	// healthy a few hundred milliseconds after the first CONNECT attempt.
	go func() {
		time.Sleep(400 * time.Millisecond)
		ln, err := net.Listen("tcp", upstreamAddr)
		if err != nil {
			return
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go serveSOCKS5Upstream(c)
			}
		}()
		_ = writeStoreHealth(statePath, "healthy")
	}()

	conn, err := net.Dial("tcp", frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	socks5Handshake(t, conn, echoAddr)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := readN(conn, 4)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestFrontFailsFastWhenEgressIsHealthy(t *testing.T) {
	// No listener at the upstream address: the dial fails immediately. A
	// healthy egress means this is a real outage, not a rotation, so the
	// front must not sit on the CONNECT for the grace window.
	upstreamAddr := reserveAddr(t)
	upstreamsPath, statePath := writeStoreFiles(t, upstreamAddr, "healthy")
	frontAddr, cancel := startFileFront(t, upstreamsPath, statePath, 3*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	token := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"+
		"Proxy-Authorization: Basic "+token+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	head := readHTTPTestHead(t, bufio.NewReader(conn))
	if !strings.Contains(head, "502") {
		t.Fatalf("expected 502, got %q", head)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("healthy egress failure took %s", elapsed)
	}
}

func TestFrontDoesNotWaitForRejectedHandshake(t *testing.T) {
	// An upstream that accepts TCP but rejects the SOCKS handshake is not a
	// rotating tunnel; waiting the grace window would only delay the error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	upstreamsPath, statePath := writeStoreFiles(t, ln.Addr().String(), "healthy")
	frontAddr, cancel := startFileFront(t, upstreamsPath, statePath, 2*time.Second)
	defer cancel()

	conn, err := net.Dial("tcp", frontAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	token := base64.StdEncoding.EncodeToString([]byte("user:pass"))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"+
		"Proxy-Authorization: Basic "+token+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	head := readHTTPTestHead(t, bufio.NewReader(conn))
	if !strings.Contains(head, "502") {
		t.Fatalf("expected 502, got %q", head)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("rejected handshake waited %s", elapsed)
	}
}

func TestParseHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"example.com:443", "example.com", 443},
		{"[2001:db8::1]:8080", "2001:db8::1", 8080},
		{"example.com", "example.com", 443},
	}
	for _, tc := range cases {
		host, port, err := parseHostPort(tc.in, 443)
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("parseHostPort(%q) = %q,%d,%v", tc.in, host, port, err)
		}
	}
}
