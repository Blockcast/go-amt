package amt

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A proxy that accepts TCP and never answers must not keep a socket once
// DiscoverRelays returns: the SOCKS greeting has no timer of ours and an HTTP
// CONNECT waits net/http's fixed 60 s, so only the release on return frees it.
func TestDoHAbandonedProxyDialIsReleased(t *testing.T) {
	for _, scheme := range []string{"socks5", "http"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			closed := make(chan struct{})
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = io.Copy(io.Discard, c) // read the greeting or CONNECT; never answer
				close(closed)
			}()
			proxyURL, err := url.Parse(scheme + "://" + ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			oldProxy := dohProxy
			dohProxy = http.ProxyURL(proxyURL)
			t.Cleanup(func() { dohProxy = oldProxy })

			_, err = DiscoverRelays(context.Background(), DRIADConfig{
				SourceAddr: driadTestSource,
				DoHServers: []string{"https://doh.invalid/dns-query"},
				Timeout:    200 * time.Millisecond,
			})
			if err == nil {
				t.Fatal("DRIAD succeeded through a silent proxy")
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the abandoned dial still holds the proxy connection 5s after DiscoverRelays returned")
			}
		})
	}
}

// A certificate's names never reach an error: the far end chose them, and a
// certificate can hold thousands (CVE-2025-61729 made printing them quadratic).
func TestDoHCertificateNamesNeverReachTheError(t *testing.T) {
	srv, roots := startNamedTLSServer(t, "\x1b]0;OWNED\a.example", func(http.ResponseWriter, *http.Request) {})
	// Reach it as doh.test: a mismatch between DNS names is the error that lists
	// the certificate's names. The dial is pinned to the server, so neither a
	// resolver nor a proxy is involved. The chain is trusted; only the name is wrong.
	transport := newDoHTransport(roots)
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	_, err = exchangeDoH(context.Background(), transport, msg, "https://doh.test:"+port+"/dns-query")
	if err == nil || !strings.Contains(err.Error(), "certificate is not valid for doh.test") {
		t.Fatalf("err = %v; want a certificate name error", err)
	}
	if strings.Contains(err.Error(), "OWNED") || strings.ContainsAny(err.Error(), "\x1b\a") {
		t.Fatalf("err = %q carries the certificate's own names", err)
	}
	// Control: x509's own text lists the names, so the check above can fire.
	if h := (x509.HostnameError{}); !errors.As(err, &h) || !strings.Contains(h.Error(), "OWNED") {
		t.Fatal("control: x509's text lists no names; the leak check cannot fire")
	}
}

// startNamedTLSServer serves handler over TLS on 127.0.0.1 with a certificate
// issued for dnsName only, and returns the roots that trust it. Any other name
// for the server, its address included, fails only the name check.
func startNamedTLSServer(t *testing.T, dnsName string, handler http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return srv, roots
}

// A proxy's reason phrase is the far end's text and can run to 64 KiB: it is
// quoted, so no control byte reaches a log raw, and cut to maxErrorText.
func TestDoHProxyReasonPhraseIsQuotedAndCut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = http.ReadRequest(bufio.NewReader(c)) // the CONNECT
		_, _ = io.WriteString(c, "HTTP/1.1 403 \x1b]0;OWNED\a"+strings.Repeat("A", 20000)+"\r\n\r\n")
	}()
	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	oldProxy := dohProxy
	dohProxy = http.ProxyURL(proxyURL)
	t.Cleanup(func() { dohProxy = oldProxy })

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = exchangeDoH(ctx, newDoHTransport(nil), msg, "https://doh.invalid/dns-query")
	if err == nil || !strings.Contains(err.Error(), "OWNED") {
		t.Fatalf("err = %v; want the proxy's reason phrase", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\a") {
		t.Fatalf("err = %q carries raw control bytes from the proxy", err)
	}
	if n := len(err.Error()); n > 2*maxErrorText {
		t.Fatalf("err is %d bytes; want the proxy's text cut to about %d", n, maxErrorText)
	}
}

// A name mismatch on an HTTPS proxy's own certificate says it is the proxy's.
func TestDoHProxyCertificateMismatchNamesTheProxy(t *testing.T) {
	proxy, roots := startNamedTLSServer(t, "proxy.example", func(http.ResponseWriter, *http.Request) {
		t.Error("request reached a proxy whose certificate does not match its name")
	})
	_, port, err := net.SplitHostPort(proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := url.Parse("https://proxy.test:" + port)
	if err != nil {
		t.Fatal(err)
	}
	// The proxy is reached as proxy.test, a DNS name, so a leak of the
	// certificate's names would show; the dial is pinned to it.
	transport := newDoHTransport(roots)
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, proxy.Listener.Addr().String())
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = exchangeDoH(ctx, transport, msg, "https://doh.invalid/dns-query")
	if err == nil || !strings.Contains(err.Error(), "proxyconnect: x509: certificate is not valid for proxy.test") {
		t.Fatalf("err = %v; want the mismatch named as the proxy's", err)
	}
	if strings.Contains(err.Error(), "proxy.example") {
		t.Fatalf("err = %q carries the proxy certificate's own names", err)
	}
}

// A resolver's Content-Type is its own text and can run to the header limit:
// the error quotes it to ASCII and cuts it to maxErrorText.
func TestDoHContentTypeErrorIsCut(t *testing.T) {
	doh := startFakeDoH(t, dohBody("application/dns-\u043cessage"+strings.Repeat("x", 20000), []byte{0}))
	_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{doh.url}, Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "content type") {
		t.Fatalf("err = %v; want a content type error", err)
	}
	if n := len(err.Error()); n > 2*maxErrorText {
		t.Fatalf("err is %d bytes; want the content type cut to about %d", n, maxErrorText)
	}
	for _, r := range err.Error() {
		if r > 0x7e {
			t.Fatalf("err = %q carries the resolver's non-ASCII text raw", err)
		}
	}
}

// Concurrent discoveries share no DoH connection: one that gives up, and
// closes its connection, cannot kill another's request to the same resolver.
func TestDoHGiveUpDoesNotKillAnotherDiscovery(t *testing.T) {
	release := make(chan struct{})
	answer := dohAnswer(t, nil, "2.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.20")
	doh := startFakeDoH(t, func(w http.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Name == dohTestQuery {
			<-release // never answered: that discovery gives up
			return
		}
		time.Sleep(400 * time.Millisecond) // still in flight when the other gives up
		answer(w, q)
	})
	t.Cleanup(func() { close(release) }) // runs before the server's Close

	stalled := make(chan error, 1)
	go func() {
		_, err := DiscoverRelays(context.Background(), DRIADConfig{SourceAddr: driadTestSource,
			DoHServers: []string{doh.url}, Timeout: 150 * time.Millisecond})
		stalled <- err
	}()
	relays, err := DiscoverRelays(context.Background(), DRIADConfig{SourceAddr: netip.MustParseAddr("69.25.95.2"),
		DoHServers: []string{doh.url}, Timeout: 3 * time.Second})
	if err != nil || len(relays) != 1 || relays[0].IP.String() != "192.0.2.20" {
		t.Fatalf("DiscoverRelays = %v, %v; want 192.0.2.20 although the other discovery gave up", relays, err)
	}
	if err := <-stalled; err == nil {
		t.Fatal("the stalled discovery succeeded")
	}
}

// A request that gave up closes its connection, so the next request dials a new
// one instead of queueing behind a stalled HTTP/2 connection.
func TestDoHCancelledRequestClosesItsConnection(t *testing.T) {
	var conns atomic.Int32
	release := make(chan struct{})
	defer close(release)
	first := true
	var mu sync.Mutex
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		stall := first
		first = false
		mu.Unlock()
		if stall {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", dohMediaType)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	transport := newDoHTransport(roots)
	t.Cleanup(transport.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := exchangeDoH(ctx, transport, msg, srv.URL+"/dns-query"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled request: err = %v, want a deadline", err)
	}
	// Bounded, so a slow runner that stalls this request instead fails rather than hangs.
	next, cancelNext := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelNext()
	if _, err := exchangeDoH(next, transport, msg, srv.URL+"/dns-query"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("second request: err = %v, want the 503 from a fresh connection", err)
	}
	if got := conns.Load(); got != 2 {
		t.Fatalf("connections = %d, want 2: the stalled one must be closed, not reused", got)
	}
}

// A body-read error is quoted too: the resolver can choose its text (Go
// 1.25.0-1.25.6 copies a chunked trailer line raw into one).
func TestDoHBodyReadErrorIsQuoted(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", dohMediaType)
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte{0, 1})
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // cut the body short after the headers
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	transport := newDoHTransport(roots)
	t.Cleanup(transport.CloseIdleConnections)

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	_, err := exchangeDoH(context.Background(), transport, msg, srv.URL+"/dns-query")
	if q := (quotedError{}); !errors.As(err, &q) {
		t.Fatalf("err = %v; want the body-read error quoted", err)
	}
}

// Quoting keeps the error's identity: callers can still classify a refused dial.
func TestDoHQuotedErrorKeepsItsType(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens: the dial is refused
	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	_, err = exchangeDoH(context.Background(), newDoHTransport(nil), msg, "https://"+addr+"/dns-query")
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("err = %v; want errors.Is(err, ECONNREFUSED) through the quoting", err)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("err = %v; want errors.As(*net.OpError) through the quoting", err)
	}
}
