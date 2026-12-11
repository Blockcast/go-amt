package amt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

// A cold DoH exchange costs several round trips, so the first of several DoH
// resolvers gets three quarters of the budget; plain DNS keeps its half.
func TestDoHFirstResolverGetsThreeQuarters(t *testing.T) {
	three := []string{"a", "b", "c"}
	doh := driadResolver{doh: true, servers: three}
	if got := doh.attemptBudget(4*time.Second, 0); got != 3*time.Second {
		t.Fatalf("first DoH attempt = %s, want 3s", got)
	}
	if got := doh.attemptBudget(time.Second, 1); got != 500*time.Millisecond {
		t.Fatalf("second DoH attempt = %s, want 500ms (split as before)", got)
	}
	if got := (driadResolver{servers: three}).attemptBudget(4*time.Second, 0); got != 2*time.Second {
		t.Fatalf("first plain-DNS attempt = %s, want 2s", got)
	}
	if got := (driadResolver{doh: true, servers: three[:1]}).attemptBudget(4*time.Second, 0); got != 4*time.Second {
		t.Fatalf("a lone DoH resolver = %s, want the whole 4s", got)
	}
}
