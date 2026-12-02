// Package proxy implements the SOCKS5 + HTTP CONNECT front proxy. Upstreams
// come from upstreams.json/egress-state.json, which the egress layer writes.
package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// FrontConfig is the runtime configuration for the front proxy.
type FrontConfig struct {
	ListenHost    string
	ListenPort    int
	AuthUser      string
	AuthPass      string
	UpstreamsPath string
	StatePath     string
	IdleTimeout   time.Duration
	DialTimeout   time.Duration
	// GraceWindow holds a new CONNECT while the egress is known to be
	// rotating or repairing. Zero disables the wait.
	GraceWindow time.Duration
}

// Front is the TCP server that accepts SOCKS5 and HTTP CONNECT.
type Front struct {
	cfg   FrontConfig
	store *Store
}

// NewFront creates a front proxy.
func NewFront(cfg FrontConfig, store *Store) *Front {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 10 * time.Minute
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	return &Front{cfg: cfg, store: store}
}

// Run accepts connections until ctx is cancelled.
func (f *Front) Run(ctx context.Context) error {
	addr := net.JoinHostPort(f.cfg.ListenHost, strconv.Itoa(f.cfg.ListenPort))
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return f.Serve(ctx, ln)
}

// Serve accepts connections on ln until ctx is cancelled. It closes ln.
func (f *Front) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	log.Printf("[front] SOCKS5/HTTP CONNECT %s provider-agnostic (active=%s) auth=%s",
		ln.Addr(), f.store.ActiveProvider(), authState(f.cfg.AuthUser))

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[front] accept: %v", err)
			continue
		}
		go f.handle(conn)
	}
}

func authState(user string) string {
	if user == "" {
		return "OFF (set PROXY_USER/PROXY_PASS!)"
	}
	return "on"
}

func (f *Front) handle(conn net.Conn) {
	defer conn.Close()
	// Bound the client handshake (greeting + CONNECT request). The relay
	// replaces this deadline with its own idle deadline on the first read.
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 16*1024)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		f.handleSOCKS5(conn, br)
		return
	}
	f.handleHTTPConnect(conn, br)
}

func (f *Front) authOK(user, pass string) bool {
	if f.cfg.AuthUser == "" {
		return true
	}
	u := subtle.ConstantTimeCompare([]byte(user), []byte(f.cfg.AuthUser))
	p := subtle.ConstantTimeCompare([]byte(pass), []byte(f.cfg.AuthPass))
	return u == 1 && p == 1
}

// connectUpstream tries the active provider's candidates in order. There is
// no direct fallback: if every candidate fails, the client gets an error.
//
// While the egress layer reports "degraded" (a hop is rotating the WARP
// identity), new connections wait for the tunnel instead of returning 502
// immediately. This is what keeps 9Router from surfacing a failed request
// during a reroll. Once the deadline expires the connection still fails
// closed, so a dead tunnel never silently falls back to the host IP.
func (f *Front) connectUpstream(host string, port int) (net.Conn, error) {
	// Only hold when a rotation/repair is actually in progress. A healthy
	// egress that cannot reach the target must fail fast; waiting the full
	// grace window would just delay the same 502.
	grace := f.cfg.GraceWindow
	if f.store.Health() != "degraded" {
		grace = 0
	}
	deadline := time.Now().Add(grace)
	var lastErr error
	for {
		timeout := f.cfg.DialTimeout
		if grace > 0 {
			if remaining := time.Until(deadline); remaining < timeout {
				timeout = remaining
			}
		}
		if timeout <= 0 {
			break
		}
		conn, retryable, err := f.dialCandidates(host, port, timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if grace <= 0 || time.Now().After(deadline) {
			break
		}
		// A healthy egress that rejects the proxy handshake (as opposed to
		// the TCP dial) is a target-level error; retrying it would only
		// delay the real failure. A dial error can mean usque is being
		// restarted, so it is always worth one more attempt inside grace.
		if !retryable && f.store.Health() == "healthy" {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream attempt")
	}
	return nil, fmt.Errorf("all upstreams failed for %s:%d: %w", host, port, lastErr)
}

// dialCandidates makes one pass over the configured upstreams. retryable is
// true when the failure was at the TCP layer (the egress process is probably
// restarting), false when the upstream answered and rejected the CONNECT.
func (f *Front) dialCandidates(host string, port int, timeout time.Duration) (net.Conn, bool, error) {
	candidates := f.store.Candidates("")
	if len(candidates) == 0 {
		return nil, false, fmt.Errorf("no upstream for %s:%d", host, port)
	}
	var lastErr error
	retryable := false
	for _, u := range candidates {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(u.Host, strconv.Itoa(u.Port)), timeout)
		if err != nil {
			lastErr = err
			retryable = true
			f.store.MarkDead(u, 30*time.Second)
			continue
		}
		// The dial timeout only covers TCP. An upstream that accepts the
		// connection but never answers the proxy handshake must not pin the
		// client forever; Python bounded this with socket.settimeout(15).
		_ = conn.SetDeadline(time.Now().Add(timeout))
		var wrapped net.Conn = conn
		if u.Kind == "http" {
			wrapped, err = httpConnectUpstream(conn, host, port, u.User, u.Password)
		} else {
			err = socks5ConnectUpstream(conn, host, port, u.User, u.Password)
		}
		if err != nil {
			lastErr = err
			f.store.MarkDead(u, 30*time.Second)
			_ = conn.Close()
			continue
		}
		_ = conn.SetDeadline(time.Time{})
		f.store.MarkAlive(u)
		return wrapped, false, nil
	}
	return nil, retryable, fmt.Errorf("all upstreams failed for %s:%d: %w", host, port, lastErr)
}

func readFull(r io.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func replySOCKS5(conn net.Conn, code byte) {
	_, _ = conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// relay copies bytes in both directions. It closes the tunnel when the egress
// epoch changes (so an old 9Router/wreq connection cannot keep using the old
// IP) or when the connection is idle for too long.
func (f *Front) relay(client, upstream net.Conn) {
	startEpoch := f.store.Epoch()
	idle := f.cfg.IdleTimeout
	a := &idleConn{Conn: client, idle: idle}
	b := &idleConn{Conn: upstream, idle: idle}

	done := make(chan error, 2)
	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	go func() {
		_, err := io.Copy(a, b)
		closeWrite(client)
		done <- err
	}()
	go func() {
		_, err := io.Copy(b, a)
		closeWrite(upstream)
		done <- err
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for i := 0; i < 2; {
		select {
		case err := <-done:
			// EOF is a clean half-close; keep the other direction until it
			// ends. A read/write error means the tunnel is broken, so close
			// both sides immediately instead of waiting for the idle timeout.
			if err != nil {
				closeAll()
				return
			}
			i++
		case <-ticker.C:
			if f.store.Epoch() != startEpoch {
				closeAll()
				return
			}
		}
	}
	closeAll()
}

// idleConn refreshes the read deadline before every Read.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(p)
}

func (c *idleConn) CloseWrite() error {
	return closeWriteErr(c.Conn)
}

func closeWriteErr(conn net.Conn) error {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// bufferedConn preserves bytes already read into a bufio.Reader while still
// exposing the underlying net.Conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	return closeWriteErr(c.Conn)
}
