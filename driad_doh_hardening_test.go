package amt

import (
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
			oldProxy, oldTransport := dohProxy, dohTransport
			dohProxy = http.ProxyURL(proxyURL)
			dohTransport = newDoHTransport(nil)
			t.Cleanup(func() { dohProxy, dohTransport = oldProxy, oldTransport })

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

// Text the far end chose, such as a certificate's names, is quoted, so a
// control byte in it never reaches a log raw.
func TestDoHTransportErrorsAreQuoted(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const evilName = "\x1b]0;OWNED\a.example"
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{evilName},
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	oldTransport := dohTransport
	dohTransport = newDoHTransport(roots) // the chain is trusted; only the name is wrong
	t.Cleanup(func() { dohTransport = oldTransport })

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	_, err = exchangeDoH(context.Background(), msg, "https://localhost:"+port+"/dns-query")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v; want a certificate name error", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\a") {
		t.Fatalf("err = %q carries raw control bytes from the certificate", err)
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
	oldTransport := dohTransport
	dohTransport = newDoHTransport(roots)
	t.Cleanup(func() { dohTransport.CloseIdleConnections(); dohTransport = oldTransport })

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := exchangeDoH(ctx, msg, srv.URL+"/dns-query"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled request: err = %v, want a deadline", err)
	}
	if _, err := exchangeDoH(context.Background(), msg, srv.URL+"/dns-query"); err == nil || !strings.Contains(err.Error(), "503") {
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
	oldTransport := dohTransport
	dohTransport = newDoHTransport(roots)
	t.Cleanup(func() { dohTransport.CloseIdleConnections(); dohTransport = oldTransport })

	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	_, err := exchangeDoH(context.Background(), msg, srv.URL+"/dns-query")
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
	_, err = exchangeDoH(context.Background(), msg, "https://"+addr+"/dns-query")
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("err = %v; want errors.Is(err, ECONNREFUSED) through the quoting", err)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("err = %v; want errors.As(*net.OpError) through the quoting", err)
	}
}
