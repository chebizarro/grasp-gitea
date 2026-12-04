//go:build full

package main

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync"
)

// net/http Shutdown does not own hijacked sockets. Track both those sockets
// and callbacks accessing the relay stores; a late frame cannot acquire a
// callback slot once shutdown begins.
type embeddedRelayDrain struct {
	mu       sync.Mutex
	stopping bool
	conns    map[*trackedRelayConn]struct{}
	active   sync.WaitGroup
}

func (d *embeddedRelayDrain) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopping {
		return false
	}
	d.active.Add(1)
	return true
}

func (d *embeddedRelayDrain) stop() {
	d.mu.Lock()
	d.stopping = true
	conns := make([]*trackedRelayConn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (d *embeddedRelayDrain) wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() { d.active.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *embeddedRelayDrain) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(relayResponseWriter{w, d}, r) })
}

type relayResponseWriter struct {
	http.ResponseWriter
	drain *embeddedRelayDrain
}

func (w relayResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w relayResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	d := w.drain
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopping {
		_ = conn.Close()
		return nil, nil, net.ErrClosed
	}
	c := &trackedRelayConn{Conn: conn, drain: d}
	if d.conns == nil {
		d.conns = make(map[*trackedRelayConn]struct{})
	}
	d.conns[c] = struct{}{}
	return c, rw, nil
}

type trackedRelayConn struct {
	net.Conn
	drain *embeddedRelayDrain
}

func (c *trackedRelayConn) Close() error {
	err := c.Conn.Close()
	c.drain.mu.Lock()
	delete(c.drain.conns, c)
	c.drain.mu.Unlock()
	return err
}
