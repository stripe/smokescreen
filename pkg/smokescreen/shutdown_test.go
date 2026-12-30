//go:build !nounit
// +build !nounit

package smokescreen

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// startShutdownTestServer returns the address of a running server, and a
// channel that is closed when StartWithConfig returns.
func startShutdownTestServer(t *testing.T, conf *Config) (string, <-chan struct{}) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	conf.Listener = listener
	require.NoError(t, conf.SetAllowRanges([]string{"127.0.0.1/32"}))
	// Skip self-connection auto-detection, which would deny our own origin.
	conf.LocalIPs = []net.IP{}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		StartWithConfig(conf, nil)
	}()
	return listener.Addr().String(), stopped
}

// startOpenRequest sends a plain HTTP request through the proxy and returns
// once it has reached the origin, which answers when finish is called. The
// result is the response body or the client's error.
func startOpenRequest(t *testing.T, proxyAddr string) (result <-chan string, finish func()) {
	t.Helper()

	started, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, "finished")
	}))
	t.Cleanup(origin.Close)
	finish = sync.OnceFunc(func() { close(release) })
	t.Cleanup(finish)

	client, err := proxyClient("http://" + proxyAddr)
	require.NoError(t, err)
	t.Cleanup(client.CloseIdleConnections)

	results := make(chan string, 1)
	go func() {
		resp, err := client.Get(origin.URL)
		if err != nil {
			results <- err.Error()
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			results <- err.Error()
			return
		}
		results <- string(body)
	}()

	select {
	case <-started:
	case got := <-results:
		t.Fatalf("request did not reach the origin: %s", got)
	}
	return results, finish
}

func requireStillRunning(t *testing.T, stopped <-chan struct{}, why string) {
	t.Helper()
	select {
	case <-stopped:
		t.Fatalf("server stopped %s", why)
	case <-time.After(250 * time.Millisecond):
	}
}

func requireStops(t *testing.T, stopped <-chan struct{}) {
	t.Helper()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestShutdownFinishesHTTPRequest(t *testing.T) {
	addr, stopped := startShutdownTestServer(t, NewConfig())
	result, finish := startOpenRequest(t, addr)

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStillRunning(t, stopped, "while a request was open")

	finish()
	require.Equal(t, "finished", <-result)
	requireStops(t, stopped)
}

// While a request keeps the server open, a CONNECT that was still dialing at
// the signal can become a tunnel. The server has to wait for that one too.
func TestShutdownFinishesTunnelOpenedMeanwhile(t *testing.T) {
	dialing, dial := make(chan struct{}), make(chan struct{})
	proxySide, originSide := net.Pipe()
	defer originSide.Close()

	conf := NewConfig()
	conf.ProxyDialTimeout = func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
		if address != "127.0.0.1:1" {
			return net.DialTimeout(network, address, timeout)
		}
		close(dialing)
		<-dial
		return proxySide, nil
	}
	addr, stopped := startShutdownTestServer(t, conf)
	result, finish := startOpenRequest(t, addr)

	tunnel, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer tunnel.Close()
	fmt.Fprint(tunnel, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
	<-dialing

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStillRunning(t, stopped, "while a request was open")

	close(dial)
	resp, err := http.ReadResponse(bufio.NewReader(tunnel), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	finish()
	require.Equal(t, "finished", <-result)
	requireStillRunning(t, stopped, "while a tunnel was open")

	tunnel.Close()
	requireStops(t, stopped)
}

func TestShutdownGivesUpAfterExitTimeout(t *testing.T) {
	conf := NewConfig()
	conf.ExitTimeout = 100 * time.Millisecond
	addr, stopped := startShutdownTestServer(t, conf)
	startOpenRequest(t, addr)

	start := time.Now()
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStops(t, stopped)
	require.GreaterOrEqual(t, time.Since(start), conf.ExitTimeout)
}

// A client that has connected but not sent a request must not delay the exit.
func TestShutdownClosesNewConnections(t *testing.T) {
	addr, stopped := startShutdownTestServer(t, NewConfig())
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer conn.Close()
	// The server has accepted the connection above once a later one is answered.
	result, finish := startOpenRequest(t, addr)
	finish()
	require.Equal(t, "finished", <-result)

	start := time.Now()
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStops(t, stopped)
	require.Less(t, time.Since(start), 2*time.Second)
}

type uncomparableConn struct {
	net.Conn
	_ []byte
}
type uncomparableListener struct{ net.Listener }

func (l uncomparableListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	return uncomparableConn{Conn: conn}, err
}

// Connections of a custom Listener don't have to work as map keys.
func TestShutdownWithUncomparableConn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	conf := NewConfig()
	require.NoError(t, conf.SetAllowRanges([]string{"127.0.0.1/32"}))
	conf.Listener = uncomparableListener{listener}
	conf.LocalIPs = []net.IP{}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		StartWithConfig(conf, nil)
	}()
	result, finish := startOpenRequest(t, listener.Addr().String())
	finish()
	require.Equal(t, "finished", <-result)

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStops(t, stopped)
}

// Requests and tunnels share one ExitTimeout. The tunnel doesn't get a new one
// after the wait for the request is over.
func TestShutdownExitTimeoutCoversRequestsAndTunnels(t *testing.T) {
	proxySide, originSide := net.Pipe()
	defer originSide.Close()

	conf := NewConfig()
	conf.ExitTimeout = 2 * time.Second
	conf.IdleTimeout = time.Minute // The tunnel must not count as idle.
	conf.ProxyDialTimeout = func(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
		if address != "127.0.0.1:1" {
			return net.DialTimeout(network, address, timeout)
		}
		return proxySide, nil
	}
	addr, stopped := startShutdownTestServer(t, conf)

	tunnel, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer tunnel.Close()
	fmt.Fprint(tunnel, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tunnel), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	startOpenRequest(t, addr)

	start := time.Now()
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	requireStops(t, stopped)
	require.Less(t, time.Since(start), 2*conf.ExitTimeout)
}

type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

// Nothing calls Shutdown when the listener fails, so there is nothing to wait
// for.
func TestListenerErrorStopsServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	conf := NewConfig()
	conf.Listener = failingListener{listener}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		StartWithConfig(conf, nil)
	}()
	requireStops(t, stopped)
}
