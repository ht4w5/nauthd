package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const transportPayload = `{"findings":[{"target":"203.0.113.1","reasons":["recovered"]}]}`

func retrySourceConfig(url string, interval time.Duration, httpDefaults, sourceExtra string) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
refresh:
  interval: %s
%s
sources:
  - name: remote-simple
    type: http
    format: simple
    url: %q
%s`, interval, httpDefaults, url, sourceExtra)
}

func hijackAndClose(w stdhttp.ResponseWriter) {
	hj, ok := w.(stdhttp.Hijacker)
	if !ok {
		w.WriteHeader(stdhttp.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.Close()
}

func sawAuthHeader(r *stdhttp.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	if r.Header.Get("Proxy-Authorization") != "" {
		return true
	}
	if r.Header.Get("Cookie") != "" {
		return true
	}
	return false
}

func TestHTTPSourceRetriesTransientFailuresUntilSuccess(t *testing.T) {
	failures := []struct {
		name string
		fail func(w stdhttp.ResponseWriter, r *stdhttp.Request)
	}{
		{name: "transport error", fail: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			hijackAndClose(w)
		}},
		{name: "http 500", fail: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.WriteHeader(stdhttp.StatusInternalServerError)
		}},
		{name: "http 503", fail: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.WriteHeader(stdhttp.StatusServiceUnavailable)
		}},
		{name: "http 429", fail: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			w.WriteHeader(stdhttp.StatusTooManyRequests)
		}},
	}
	for _, failure := range failures {
		t.Run(failure.name, func(t *testing.T) {
			var attempts atomic.Int32
			var authSeen atomic.Bool
			source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if sawAuthHeader(r) {
					authSeen.Store(true)
				}
				if attempts.Add(1) == 1 {
					failure.fail(w, r)
					return
				}
				_, _ = io.WriteString(w, transportPayload)
			}))
			t.Cleanup(source.Close)

			cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 1
`, "")
			srv := startSeam(t, loadConfig(t, cfgYAML))
			waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
			if got := attempts.Load(); got != 2 {
				t.Fatalf("attempts = %d, want 2 (initial + one retry)", got)
			}
			if authSeen.Load() {
				t.Fatal("source request carried an auth header, want none")
			}
		})
	}
}

func TestHTTPSourceRetryAttemptLimitsAndNonRetryableFailures(t *testing.T) {
	oversized := transportPayload + strings.Repeat(" ", 200)
	tests := []struct {
		name          string
		retries       int
		handler       func(w stdhttp.ResponseWriter, r *stdhttp.Request)
		sourceExtra   string
		wantAttempts  int32
		wantAllowOnly bool
	}{
		{
			name:    "5xx exhausts configured extra attempts",
			retries: 2,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusBadGateway)
			},
			wantAttempts: 3,
		},
		{
			name:    "429 exhausts configured extra attempts",
			retries: 2,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusTooManyRequests)
			},
			wantAttempts: 3,
		},
		{
			name:    "transport error exhausts configured extra attempts",
			retries: 2,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				hijackAndClose(w)
			},
			wantAttempts: 3,
		},
		{
			name:    "zero retries means one attempt",
			retries: 0,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusInternalServerError)
			},
			wantAttempts: 1,
		},
		{
			name:    "non-429 404 is not retried",
			retries: 3,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusNotFound)
			},
			wantAttempts: 1,
		},
		{
			name:    "non-429 400 is not retried",
			retries: 3,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				w.WriteHeader(stdhttp.StatusBadRequest)
			},
			wantAttempts: 1,
		},
		{
			name:    "parse failure is not retried",
			retries: 3,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, `{not valid json`)
			},
			wantAttempts: 1,
		},
		{
			name:    "size limit violation is not retried",
			retries: 3,
			handler: func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, oversized)
			},
			sourceExtra:  "    max_bytes: 64\n",
			wantAttempts: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var attempts atomic.Int32
			source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				attempts.Add(1)
				tt.handler(w, r)
			}))
			t.Cleanup(source.Close)

			httpDefaults := fmt.Sprintf(`
  http:
    timeout: 2s
    retries: %d
`, tt.retries)
			cfgYAML := retrySourceConfig(source.URL, time.Hour, httpDefaults, tt.sourceExtra)
			srv, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
			waitForLog(t, buf, "refresh failed; keeping previous ruleset")
			if got := attempts.Load(); got != tt.wantAttempts {
				t.Fatalf("attempts = %d, want %d", got, tt.wantAttempts)
			}
			if res := requestAuth(t, nil, "GET", srv.URL+"/", "203.0.113.1", ""); res.status != 200 || res.rejectReason != "" {
				t.Fatalf("after failed refresh status=%d reason=%q, want allow from empty Ruleset", res.status, res.rejectReason)
			}
		})
	}
}

func TestHTTPSourceRetryBackoffSequence(t *testing.T) {
	var mu sync.Mutex
	var attempts []time.Time
	source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		mu.Lock()
		attempts = append(attempts, time.Now())
		mu.Unlock()
		w.WriteHeader(stdhttp.StatusServiceUnavailable)
	}))
	t.Cleanup(source.Close)

	cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 3
`, "")
	_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
	waitForLog(t, buf, "refresh failed; keeping previous ruleset")

	mu.Lock()
	times := append([]time.Time(nil), attempts...)
	mu.Unlock()
	if len(times) != 4 {
		t.Fatalf("attempts = %d, want 4 (initial + 3 retries)", len(times))
	}
	expected := []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond}
	for i, want := range expected {
		got := times[i+1].Sub(times[i])
		if got < want-40*time.Millisecond {
			t.Fatalf("backoff gap %d = %v, want at least ~%v", i, got, want)
		}
		if got > want+900*time.Millisecond {
			t.Fatalf("backoff gap %d = %v, want around %v", i, got, want)
		}
	}
}

func TestHTTPSourceGlobalDefaultsAndPerSourceOverrides(t *testing.T) {
	t.Run("global retries default applies to sources without override", func(t *testing.T) {
		var attempts atomic.Int32
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if attempts.Add(1) <= 2 {
				w.WriteHeader(stdhttp.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, transportPayload)
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 2
`, "")
		srv := startSeam(t, loadConfig(t, cfgYAML))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3 from global retries=2", got)
		}
	})

	t.Run("per-source retries override global to zero", func(t *testing.T) {
		var attempts atomic.Int32
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			attempts.Add(1)
			w.WriteHeader(stdhttp.StatusServiceUnavailable)
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 2
`, "    retries: 0\n")
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 from per-source retries=0", got)
		}
	})

	t.Run("per-source retries override global to two", func(t *testing.T) {
		var attempts atomic.Int32
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if attempts.Add(1) <= 2 {
				w.WriteHeader(stdhttp.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, transportPayload)
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, "    retries: 2\n")
		srv := startSeam(t, loadConfig(t, cfgYAML))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3 from per-source retries=2", got)
		}
	})

	t.Run("global timeout default applies to sources without override", func(t *testing.T) {
		var attempts atomic.Int32
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			attempts.Add(1)
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 50ms
    retries: 0
`, "")
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
	})

	t.Run("per-source timeout overrides global", func(t *testing.T) {
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 10s
    retries: 0
`, "    timeout: 50ms\n")
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	})

	t.Run("timeout covers body read and applies per attempt", func(t *testing.T) {
		var attempts atomic.Int32
		source := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(stdhttp.StatusOK)
				_, _ = io.WriteString(w, `{"findings":[`)
				if flusher, ok := w.(stdhttp.Flusher); ok {
					flusher.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
				return
			}
			_, _ = io.WriteString(w, transportPayload)
		}))
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 80ms
    retries: 1
`, "")
		start := time.Now()
		srv := startSeam(t, loadConfig(t, cfgYAML))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2 (first timed out during body, retry succeeded)", got)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("refresh took %v, want bounded by per-attempt timeout and retry", elapsed)
		}
	})
}

type testPKI struct {
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	caPEM         []byte
	caPool        *x509.CertPool
	serverCert    tls.Certificate
	clientCertPEM []byte
	clientKeyPEM  []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	series := int64(1)
	nextSerial := func() *big.Int {
		series++
		return big.NewInt(series)
	}
	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "nauthd-test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA cert to pool failed")
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: "nauthd-test-client"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	return &testPKI{
		caCert:        caCert,
		caKey:         caKey,
		caPEM:         caPEM,
		caPool:        caPool,
		serverCert:    serverCert,
		clientCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		clientKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER}),
	}
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func startTLSSourceServer(t *testing.T, pki *testPKI, clientAuth tls.ClientAuthType, handler stdhttp.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   clientAuth,
		ClientCAs:    pki.caPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPSourceTLS(t *testing.T) {
	pki := newTestPKI(t)
	caPath := writeTempFile(t, "ca.pem", pki.caPEM)
	certPath := writeTempFile(t, "client.pem", pki.clientCertPEM)
	keyPath := writeTempFile(t, "client.key", pki.clientKeyPEM)

	t.Run("custom ca_cert alone verifies server without client certificate", func(t *testing.T) {
		var authSeen atomic.Bool
		var clientCerts atomic.Int32
		var certCheckDone atomic.Bool
		source := startTLSSourceServer(t, pki, tls.RequestClientCert, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if sawAuthHeader(r) {
				authSeen.Store(true)
			}
			if r.TLS != nil {
				clientCerts.Store(int32(len(r.TLS.PeerCertificates)))
				certCheckDone.Store(true)
			}
			_, _ = io.WriteString(w, transportPayload)
		}))
		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, fmt.Sprintf("    tls:\n      ca_cert: %q\n", caPath))
		srv := startSeam(t, loadConfig(t, cfgYAML))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
		if authSeen.Load() {
			t.Fatal("TLS source request carried an auth header, want none")
		}
		if !certCheckDone.Load() {
			t.Fatal("source handler never observed TLS connection state")
		}
		if got := clientCerts.Load(); got != 0 {
			t.Fatalf("client certificates presented = %d, want 0 with ca_cert alone", got)
		}
	})

	t.Run("cert and key enable mTLS", func(t *testing.T) {
		var clientCerts atomic.Int32
		var authSeen atomic.Bool
		source := startTLSSourceServer(t, pki, tls.RequireAndVerifyClientCert, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if sawAuthHeader(r) {
				authSeen.Store(true)
			}
			if r.TLS != nil {
				clientCerts.Store(int32(len(r.TLS.PeerCertificates)))
			}
			_, _ = io.WriteString(w, transportPayload)
		}))
		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, fmt.Sprintf("    tls:\n      ca_cert: %q\n      cert: %q\n      key: %q\n", caPath, certPath, keyPath))
		srv := startSeam(t, loadConfig(t, cfgYAML))
		waitForDecision(t, srv, "203.0.113.1", "", 403, "recovered")
		if got := clientCerts.Load(); got != 1 {
			t.Fatalf("client certificates presented = %d, want 1 for mTLS", got)
		}
		if authSeen.Load() {
			t.Fatal("TLS source request carried an auth header, want none")
		}
	})

	t.Run("mTLS server rejects source without client certificate", func(t *testing.T) {
		source := startTLSSourceServer(t, pki, tls.RequireAndVerifyClientCert, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, transportPayload)
		}))
		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, fmt.Sprintf("    tls:\n      ca_cert: %q\n", caPath))
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	})

	t.Run("system roots used when ca_cert omitted", func(t *testing.T) {
		source := startTLSSourceServer(t, pki, tls.NoClientCert, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, transportPayload)
		}))
		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, "")
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	})

	t.Run("TLS below 1.2 is not negotiated", func(t *testing.T) {
		source := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			_, _ = io.WriteString(w, transportPayload)
		}))
		source.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS11,
		}
		source.StartTLS()
		t.Cleanup(source.Close)

		cfgYAML := retrySourceConfig(source.URL, time.Hour, `
  http:
    timeout: 2s
    retries: 0
`, fmt.Sprintf("    tls:\n      ca_cert: %q\n", caPath))
		_, buf := startLoggedSeam(t, loadConfig(t, cfgYAML))
		waitForLog(t, buf, "refresh failed; keeping previous ruleset")
	})
}
