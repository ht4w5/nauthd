package aclsource

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ht4w5/nauthd/internal/app/refresh"
	"github.com/ht4w5/nauthd/internal/domain/acl"
)

const (
	defaultFetchTimeout = 10 * time.Second
	defaultMaxBytes     = 8 * 1024 * 1024
	retryBaseBackoff    = 200 * time.Millisecond
	retryMaxBackoff     = 5 * time.Second
)

type TLSConfig struct {
	CACert string
	Cert   string
	Key    string
}

type HTTPSourceConfig struct {
	Name           string
	URL            string
	Format         string
	Timeout        time.Duration
	Retries        int
	MaxBytes       int64
	UserAgent      string
	ReasonRegex    string
	ReasonFallback *string
	TLS            *TLSConfig
	Observer       refresh.Observer
}

type HTTPSource struct {
	name        string
	url         string
	format      string
	timeout     time.Duration
	retries     int
	maxBytes    int64
	userAgent   string
	reasonRules acl.ReasonRules
	client      *stdhttp.Client
	observer    refresh.Observer
}

// NewHTTPSource validates the Source Reason rules and builds an HTTP fetcher.
// reasonFallback defaults to name when nil.
func NewHTTPSource(cfg HTTPSourceConfig) (*HTTPSource, error) {
	fallback := cfg.Name
	if cfg.ReasonFallback != nil {
		fallback = *cfg.ReasonFallback
	}
	reasonRules, err := acl.NewReasonRules(cfg.ReasonRegex, fallback)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", cfg.Name, err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	retries := cfg.Retries
	if retries < 0 {
		retries = 0
	}
	parsedURL, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("source %q: parse url: %w", cfg.Name, err)
	}
	transport, err := buildTransport(parsedURL, cfg.TLS)
	if err != nil {
		return nil, fmt.Errorf("source %q: %w", cfg.Name, err)
	}
	client := &stdhttp.Client{
		Transport: transport,
		CheckRedirect: func(req *stdhttp.Request, via []*stdhttp.Request) error {
			return stdhttp.ErrUseLastResponse
		},
	}
	observer := cfg.Observer
	if observer == nil {
		observer = refresh.NopObserver{}
	}
	return &HTTPSource{
		name:        cfg.Name,
		url:         cfg.URL,
		format:      cfg.Format,
		timeout:     timeout,
		retries:     retries,
		maxBytes:    maxBytes,
		userAgent:   cfg.UserAgent,
		reasonRules: reasonRules,
		client:      client,
		observer:    observer,
	}, nil
}

func buildTransport(parsedURL *url.URL, tlsCfg *TLSConfig) (*stdhttp.Transport, error) {
	var transport *stdhttp.Transport
	if base, ok := stdhttp.DefaultTransport.(*stdhttp.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &stdhttp.Transport{}
	}
	if parsedURL.Scheme != "https" {
		if tlsCfg != nil {
			return nil, fmt.Errorf("tls is only allowed with an https url")
		}
		return transport, nil
	}
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsCfg != nil {
		if tlsCfg.CACert != "" {
			pemBytes, err := os.ReadFile(tlsCfg.CACert)
			if err != nil {
				return nil, fmt.Errorf("read tls ca_cert: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("tls ca_cert %q contains no valid certificates", tlsCfg.CACert)
			}
			clientTLS.RootCAs = pool
		}
		hasCert := strings.TrimSpace(tlsCfg.Cert) != ""
		hasKey := strings.TrimSpace(tlsCfg.Key) != ""
		if hasCert != hasKey {
			return nil, fmt.Errorf("tls.cert and tls.key must be provided together")
		}
		if hasCert {
			cert, err := tls.LoadX509KeyPair(tlsCfg.Cert, tlsCfg.Key)
			if err != nil {
				return nil, fmt.Errorf("load tls client certificate: %w", err)
			}
			clientTLS.Certificates = []tls.Certificate{cert}
		}
	}
	transport.TLSClientConfig = clientTLS
	return transport, nil
}

func (s *HTTPSource) Name() string { return s.name }

func (s *HTTPSource) IsHTTPSource() bool { return true }

func (s *HTTPSource) Load(ctx context.Context) (Result, error) {
	maxAttempts := s.retries + 1
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return Result{}, fmt.Errorf("source %q: %w", s.name, err)
		}
		started := time.Now()
		body, statusCode, retryable, err := s.fetchAttempt(ctx)
		duration := time.Since(started)
		s.observer.SourceFetchAttempt(refresh.SourceFetchAttempt{
			Time:        started,
			Source:      s.name,
			Attempt:     attempt,
			MaxAttempts: maxAttempts,
			StatusCode:  statusCode,
			Err:         err,
			Duration:    duration,
		})
		if err == nil {
			return s.parse(body)
		}
		if !retryable || attempt >= maxAttempts {
			return Result{}, fmt.Errorf("source %q: %w", s.name, err)
		}
		backoff := retryBackoff(attempt - 1)
		s.observer.SourceFetchRetry(refresh.SourceFetchRetry{
			Time:        time.Now(),
			Source:      s.name,
			Attempt:     attempt,
			MaxAttempts: maxAttempts,
			Backoff:     backoff,
			StatusCode:  statusCode,
			Err:         err,
		})
		if waitErr := sleepBackoff(ctx, backoff); waitErr != nil {
			return Result{}, fmt.Errorf("source %q: %w", s.name, waitErr)
		}
	}
}

func (s *HTTPSource) fetchAttempt(ctx context.Context) ([]byte, int, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, false, err
	}
	attemptCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := stdhttp.NewRequestWithContext(attemptCtx, stdhttp.MethodGet, s.url, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("build request: %w", err)
	}
	if s.userAgent != "" {
		req.Header.Set("User-Agent", s.userAgent)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, ctx.Err() == nil, fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close()
	statusCode := resp.StatusCode
	switch {
	case statusCode == stdhttp.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBytes+1))
		if err != nil {
			return nil, statusCode, ctx.Err() == nil, fmt.Errorf("read body: %w", err)
		}
		if int64(len(body)) > s.maxBytes {
			return nil, statusCode, false, fmt.Errorf("response body exceeds max_bytes %d", s.maxBytes)
		}
		return body, statusCode, false, nil
	case statusCode == stdhttp.StatusTooManyRequests ||
		(statusCode >= 500 && statusCode <= 599):
		return nil, statusCode, true, fmt.Errorf("unexpected HTTP status %d", statusCode)
	default:
		return nil, statusCode, false, fmt.Errorf("unexpected HTTP status %d", statusCode)
	}
}

func (s *HTTPSource) parse(body []byte) (Result, error) {
	switch s.format {
	case "simple":
		result, err := parseSimple(body, s.reasonRules)
		if err != nil {
			return result, fmt.Errorf("source %q: %w", s.name, err)
		}
		return result, nil
	case "bandage-v0":
		result, err := parseBandage(body, s.reasonRules)
		if err != nil {
			return result, fmt.Errorf("source %q: %w", s.name, err)
		}
		return result, nil
	default:
		return Result{}, fmt.Errorf("source %q: unsupported format %q", s.name, s.format)
	}
}

func retryBackoff(retry int) time.Duration {
	if retry < 0 {
		retry = 0
	}
	if retry >= 32 {
		return retryMaxBackoff
	}
	delay := retryBaseBackoff << uint(retry)
	if delay < retryBaseBackoff || delay > retryMaxBackoff {
		return retryMaxBackoff
	}
	return delay
}

func sleepBackoff(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
