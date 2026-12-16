package goproxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sync/atomic"

	"golang.org/x/net/http/httpproxy"
)

// The basic proxy type. Implements http.Handler.
type ProxyHttpServer struct {
	// session variable must be aligned in i386
	// see http://golang.org/src/pkg/sync/atomic/doc.go#L41
	sess int64
	// KeepDestinationHeaders indicates the proxy should retain any headers present in the http.Response before proxying
	KeepDestinationHeaders bool
	// KeepAcceptEncoding, if true, prevents the proxy from dropping
	// Accept-Encoding headers from the client.
	//
	// Note that the outbound http.Transport may still choose to add
	// Accept-Encoding: gzip if the client did not explicitly send an
	// Accept-Encoding header. To disable this behavior, set
	// Tr.DisableCompression to true.
	KeepAcceptEncoding bool
	// setting Verbose to true will log information on each request sent to the proxy
	Verbose         bool
	Logger          *log.Logger
	NonproxyHandler http.Handler
	reqHandlers     []ReqHandler
	respHandlers    []RespHandler
	httpsHandlers   []HttpsHandler
	Tr              *http.Transport

	// ConnectDial will be used to create TCP connections for CONNECT requests
	// if nil Tr.Dial will be used
	ConnectDial func(network string, addr string) (net.Conn, error)

	// ConnectDialContext will be used to create TCP connections for CONNECT requests
	// if nil Tr.Dial will be used
	ConnectDialContext func(ctx *ProxyCtx, network string, addr string) (net.Conn, error)

	// ConnectCopyHandler allows users to implement a custom copy routine when forwarding data
	// between the proxy client and proxy target for CONNECT requests
	ConnectCopyHandler func(ctx *ProxyCtx, client, target net.Conn)

	// ConnectClientConnHandler allows users to set a callback function which gets passed
	// the hijacked proxy client net.Conn. This is useful for wrapping the connection
	// to implement timeouts or additional tracing.
	ConnectClientConnHandler func(net.Conn) net.Conn

	// ConnectRespHandler allows users to mutate the response to the CONNECT request before it
	// is returned to the client.
	ConnectRespHandler func(ctx *ProxyCtx, resp *http.Response) error

	// UpstreamProxyTLSConfigHandler is called after TCP establishment but before TLS
	// connection to an upstream HTTPS proxy.
	// If it returns an error, the connection is closed and the error is returned to the client.
	UpstreamProxyTLSConfigHandler func(ctx *ProxyCtx, baseConfig *tls.Config, proxyURL *url.URL) (*tls.Config, error)

	// UpstreamProxyConnectReqHandler is called before sending a CONNECT request to an upstream proxy.
	// It can modify the request that will be sent to the upstream proxy.
	// If it returns an error, the connection is closed and the error is returned to the client.
	UpstreamProxyConnectReqHandler func(ctx *ProxyCtx, req *http.Request) error

	// HTTPRequestCompleteHandler runs once after plain HTTP forwarding and upload
	// closure. It excludes CONNECT, MITM, and NonproxyHandler requests. Configure
	// before serving; callbacks must be concurrency-safe and may run on transport
	// goroutines after ServeHTTP returns. Do not use the ResponseWriter.
	HTTPRequestCompleteHandler func(ctx *ProxyCtx, stats HTTPRequestStats)

	// Proxy configuration.
	HttpProxyAddr  *string
	HttpsProxyAddr *string
	NoProxy        *string

	// AddServerIpHeader will be used to add custom X-Server-IP header to CONNECT response before it
	// is return to the client
	AddServerIpHeader bool
}

var hasPort = regexp.MustCompile(`:\d+$`)

type ContextKey string

const ProxyContextKey ContextKey = "proxyContext"

func copyHeaders(dst, src http.Header, keepDestHeaders bool) {
	if !keepDestHeaders {
		for k := range dst {
			dst.Del(k)
		}
	}
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func isEof(r *bufio.Reader) bool {
	_, err := r.Peek(1)
	if err == io.EOF {
		return true
	}
	return false
}

func (proxy *ProxyHttpServer) filterRequest(r *http.Request, ctx *ProxyCtx) (req *http.Request, resp *http.Response) {
	req = r
	for _, h := range proxy.reqHandlers {
		req, resp = h.Handle(r, ctx)
		// non-nil resp means the handler decided to skip sending the request
		// and return canned response instead.
		if resp != nil {
			break
		}
	}
	return
}
func (proxy *ProxyHttpServer) filterResponse(respOrig *http.Response, ctx *ProxyCtx) (resp *http.Response) {
	resp = respOrig
	for _, h := range proxy.respHandlers {
		ctx.Resp = resp
		resp = h.Handle(resp, ctx)
	}
	return
}

func removeProxyHeaders(ctx *ProxyCtx, r *http.Request) {
	r.RequestURI = "" // this must be reset when serving a request with the client
	ctx.Logf("Sending request %v %v", r.Method, r.URL.String())
	if !ctx.proxy.KeepAcceptEncoding {
		// If no Accept-Encoding header exists, Transport will add the headers it can accept
		// and would wrap the response body with the relevant reader.
		r.Header.Del("Accept-Encoding")
	}
	// curl can add that, see
	// https://jdebp.eu./FGA/web-proxy-connection-header.html
	r.Header.Del("Proxy-Connection")
	r.Header.Del("Proxy-Authenticate")
	r.Header.Del("Proxy-Authorization")
	// Connection, Authenticate and Authorization are single hop Header:
	// http://www.w3.org/Protocols/rfc2616/rfc2616.txt
	// 14.10 Connection
	//   The Connection general-header field allows the sender to specify
	//   options that are desired for that particular connection and MUST NOT
	//   be communicated by proxies over further connections.
	r.Header.Del("Connection")
}

// Standard net/http function. Shouldn't be used directly, http.Serve will use it.
func (proxy *ProxyHttpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	//r.Header["X-Forwarded-For"] = w.RemoteAddr()
	if r.Method == "CONNECT" {
		proxy.handleHttps(w, r)
	} else {
		ctx := &ProxyCtx{Req: r, Session: atomic.AddInt64(&proxy.sess, 1), proxy: proxy}

		var err error
		ctx.Logf("Got request %v %v %v %v", r.URL.Path, r.Host, r.Method, r.URL.String())
		if !r.URL.IsAbs() {
			proxy.NonproxyHandler.ServeHTTP(w, r)
			return
		}
		var completion *httpRequestCompletion
		var responseBodyCounter *httpResponseBodyCounter
		if proxy.HTTPRequestCompleteHandler != nil {
			completion = &httpRequestCompletion{
				handler: proxy.HTTPRequestCompleteHandler,
				ctx:     ctx,
			}
			defer func() {
				if err == nil {
					err = ctx.Error
				}
				completion.finish(err, responseBodyCounter)
			}()
		}
		r, resp := proxy.filterRequest(r, ctx)

		if resp == nil {
			removeProxyHeaders(ctx, r)
			if completion != nil {
				// Copy to avoid exposing the wrappers to request filters or callers.
				// Keep the shared Trailer map, which the server fills at body EOF.
				requestCopy := *r
				r = &requestCopy
				if r.Body != nil && r.Body != http.NoBody {
					r.Body = completion.requestBody(r.Body)
				}
				if getBody := r.GetBody; getBody != nil {
					r.GetBody = func() (io.ReadCloser, error) {
						body, bodyErr := getBody()
						if bodyErr != nil {
							return nil, bodyErr
						}
						return completion.requestBody(body), nil
					}
				}
			}
			resp, err = ctx.RoundTrip(r)
			if err != nil {
				ctx.Error = err
				resp = proxy.filterResponse(nil, ctx)
				if resp == nil {
					ctx.Logf("error read response %v %v:", r.URL.Host, err.Error())
					http.Error(w, err.Error(), 500)
					return
				}
			}
			if completion != nil && err == nil && resp.Body != nil {
				responseBodyCounter = &httpResponseBodyCounter{ReadCloser: resp.Body, completion: completion}
				if writerTo, ok := resp.Body.(io.WriterTo); ok {
					resp.Body = &httpResponseBodyWriterTo{httpResponseBodyCounter: responseBodyCounter, writerTo: writerTo}
				} else {
					resp.Body = responseBodyCounter
				}
			}
			ctx.Logf("Received response %v", resp.Status)
		}
		origBody := resp.Body
		resp = proxy.filterResponse(resp, ctx)
		if completion != nil {
			ctx.Resp = resp
		}
		defer origBody.Close()
		ctx.Logf("Copying response to client %v [%d]", resp.Status, resp.StatusCode)
		// http.ResponseWriter will take care of filling the correct response length
		// Setting it now, might impose wrong value, contradicting the actual new
		// body the user returned.
		// We keep the original body to remove the header only if things changed.
		// This will prevent problems with HEAD requests where there's no body, yet,
		// the Content-Length header should be set.
		if origBody != resp.Body {
			resp.Header.Del("Content-Length")
		}
		copyHeaders(w.Header(), resp.Header, proxy.KeepDestinationHeaders)
		w.WriteHeader(resp.StatusCode)
		nr, copyErr := io.Copy(w, resp.Body)
		if err == nil {
			err = copyErr
		}
		if closeErr := resp.Body.Close(); closeErr != nil {
			ctx.Warnf("Can't close response body %v", closeErr)
			if err == nil {
				err = closeErr
			}
		}
		ctx.Logf("Copied %v bytes to client error=%v", nr, copyErr)
	}
}

type options struct {
	httpProxyAddr     *string
	httpsProxyAddr    *string
	noProxy           *string
	addServerIpHeader bool
}
type fnOption func(*options)

func (fn fnOption) apply(opts *options) { fn(opts) }

type ProxyHttpServerOptions interface {
	apply(*options)
}

// WithHttpProxyAddr overrides HTTP_PROXY. Nil inherits it, an empty string clears it.
func WithHttpProxyAddr(httpProxyAddr *string) ProxyHttpServerOptions {
	return fnOption(func(opts *options) {
		opts.httpProxyAddr = httpProxyAddr
	})
}

// WithHttpsProxyAddr overrides HTTPS_PROXY. Nil inherits it, an empty string clears it.
func WithHttpsProxyAddr(httpsProxyAddr *string) ProxyHttpServerOptions {
	return fnOption(func(opts *options) {
		opts.httpsProxyAddr = httpsProxyAddr
	})
}

// WithNoProxy overrides NO_PROXY for this server. An empty string clears it.
func WithNoProxy(noProxy string) ProxyHttpServerOptions {
	return fnOption(func(opts *options) {
		opts.noProxy = &noProxy
	})
}

func WithAddServerIpHeader(addServerIpHeader bool) ProxyHttpServerOptions {
	return fnOption(func(opts *options) {
		opts.addServerIpHeader = addServerIpHeader
	})
}

// NewProxyHttpServer creates and returns a proxy server, logging to stderr by default
func NewProxyHttpServer(opts ...ProxyHttpServerOptions) *ProxyHttpServer {
	var appliedOpts options
	for _, opt := range opts {
		opt.apply(&appliedOpts)
	}

	proxy := ProxyHttpServer{
		Logger:        log.New(os.Stderr, "", log.LstdFlags),
		reqHandlers:   []ReqHandler{},
		respHandlers:  []RespHandler{},
		httpsHandlers: []HttpsHandler{},
		NonproxyHandler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			http.Error(w, "This is a proxy server. Does not respond to non-proxy requests.", 500)
		}),
		Tr:                &http.Transport{TLSClientConfig: tlsClientSkipVerify, Proxy: http.ProxyFromEnvironment},
		AddServerIpHeader: appliedOpts.addServerIpHeader,
		HttpProxyAddr:     appliedOpts.httpProxyAddr,
		HttpsProxyAddr:    appliedOpts.httpsProxyAddr,
		NoProxy:           appliedOpts.noProxy,
	}

	// httpProxyCfg holds configuration for HTTP proxy settings. See FromEnvironment for details.
	httpProxyCfg := httpproxy.FromEnvironment()

	if proxy.HttpProxyAddr != nil {
		httpProxyCfg.HTTPProxy = *proxy.HttpProxyAddr
	}
	if proxy.HttpsProxyAddr != nil {
		httpProxyCfg.HTTPSProxy = *proxy.HttpsProxyAddr
	}
	if proxy.NoProxy != nil {
		httpProxyCfg.NoProxy = *proxy.NoProxy
	}
	if proxy.HttpsProxyAddr == nil && proxy.NoProxy == nil {
		proxy.ConnectDial = proxy.dialerFromEnv()
	}

	if proxy.HttpProxyAddr != nil || proxy.HttpsProxyAddr != nil || proxy.NoProxy != nil {
		proxy.Tr.Proxy = func(req *http.Request) (*url.URL, error) {
			cfg := *httpProxyCfg
			if req.URL.Scheme == "https" && proxy.HttpsProxyAddr != nil {
				// Older httpproxy versions fall back to HTTP_PROXY for HTTPS.
				cfg.HTTPProxy = ""
			}
			return cfg.ProxyFunc()(req.URL)
		}
	}

	return &proxy
}
