package aclsource

import (
	"context"
	"fmt"
	"io"
	stdhttp "net/http"
	"time"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

const (
	defaultFetchTimeout = 10 * time.Second
	defaultMaxBytes     = 8 * 1024 * 1024
)

type HTTPSourceConfig struct {
	Name           string
	URL            string
	Format         string
	Timeout        time.Duration
	MaxBytes       int64
	UserAgent      string
	ReasonRegex    string
	ReasonFallback *string
}

type HTTPSource struct {
	name      string
	url       string
	format    string
	timeout   time.Duration
	maxBytes  int64
	userAgent string
	policy    acl.ReasonPolicy
	client    *stdhttp.Client
}

// NewHTTPSource validates the Source reason policy and builds an HTTP fetcher.
// reasonFallback defaults to name when nil.
func NewHTTPSource(cfg HTTPSourceConfig) (*HTTPSource, error) {
	fallback := cfg.Name
	if cfg.ReasonFallback != nil {
		fallback = *cfg.ReasonFallback
	}
	policy, err := acl.NewReasonPolicy(cfg.ReasonRegex, fallback)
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
	client := &stdhttp.Client{
		CheckRedirect: func(req *stdhttp.Request, via []*stdhttp.Request) error {
			return stdhttp.ErrUseLastResponse
		},
	}
	return &HTTPSource{
		name:      cfg.Name,
		url:       cfg.URL,
		format:    cfg.Format,
		timeout:   timeout,
		maxBytes:  maxBytes,
		userAgent: cfg.UserAgent,
		policy:    policy,
		client:    client,
	}, nil
}

func (s *HTTPSource) Name() string { return s.name }

func (s *HTTPSource) Load(ctx context.Context) (Result, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := stdhttp.NewRequestWithContext(attemptCtx, stdhttp.MethodGet, s.url, nil)
	if err != nil {
		return Result{}, fmt.Errorf("source %q: build request: %w", s.name, err)
	}
	if s.userAgent != "" {
		req.Header.Set("User-Agent", s.userAgent)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("source %q: fetch: %w", s.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != stdhttp.StatusOK {
		return Result{}, fmt.Errorf("source %q: unexpected HTTP status %d", s.name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("source %q: read body: %w", s.name, err)
	}
	if int64(len(body)) > s.maxBytes {
		return Result{}, fmt.Errorf("source %q: response body exceeds max_bytes %d", s.name, s.maxBytes)
	}
	switch s.format {
	case "simple":
		result, err := parseSimple(body, s.policy)
		if err != nil {
			return result, fmt.Errorf("source %q: %w", s.name, err)
		}
		return result, nil
	case "bandage-v0":
		result, err := parseBandage(body, s.policy)
		if err != nil {
			return result, fmt.Errorf("source %q: %w", s.name, err)
		}
		return result, nil
	default:
		return Result{}, fmt.Errorf("source %q: unsupported format %q", s.name, s.format)
	}
}
