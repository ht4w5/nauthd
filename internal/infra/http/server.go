// Package http implements nauthd's nginx auth_request HTTP interface.
package http

import (
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

const (
	RealIPHeader       = "Nauthd-Real-IP"
	UserAgentHeader    = "Nauthd-User-Agent"
	RejectReasonHeader = "Nauthd-Reject-Reason"
)

type Authorizer interface {
	Decide(ip netip.Addr, userAgent string) acl.Decision
}

type AuthOutcome string

const (
	AuthOutcomeAllow           AuthOutcome = "allow"
	AuthOutcomeDeny            AuthOutcome = "deny"
	AuthOutcomeInvalidIdentity AuthOutcome = "invalid_identity"
)

type InvalidIdentityCategory string

const (
	InvalidIdentityMissing   InvalidIdentityCategory = "missing"
	InvalidIdentityMultiple  InvalidIdentityCategory = "multiple"
	InvalidIdentityMalformed InvalidIdentityCategory = "malformed"
	InvalidIdentityZone      InvalidIdentityCategory = "zone"
)

// RequestObservation records the outcome and duration of one auth request.
type RequestObservation struct {
	Outcome                 AuthOutcome
	InvalidIdentityCategory InvalidIdentityCategory
	Duration                time.Duration
}

// Observer receives one observation for every auth request.
type Observer interface {
	ObserveAuthRequest(RequestObservation)
}

type Handler struct {
	authorizer Authorizer
	observer   Observer
}

func NewHandler(authorizer Authorizer, observers ...Observer) *Handler {
	h := &Handler{authorizer: authorizer}
	if len(observers) > 0 {
		h.observer = observers[0]
	}
	return h
}

// ParseRealIP extracts a single literal IP from Nauthd-Real-IP. It trims
// surrounding whitespace, rejects multiple header values, zones, ports,
// brackets, CIDR notation and comma lists, and unmaps IPv4-mapped IPv6.
func ParseRealIP(header http.Header) (netip.Addr, bool) {
	addr, ok, _ := ParseRealIPWithCategory(header)
	return addr, ok
}

// ParseRealIPWithCategory parses Nauthd-Real-IP like ParseRealIP and also
// reports a fixed diagnostic category when the Client identity header is
// invalid.
func ParseRealIPWithCategory(header http.Header) (netip.Addr, bool, InvalidIdentityCategory) {
	values := header.Values(RealIPHeader)
	if len(values) > 1 {
		return netip.Addr{}, false, InvalidIdentityMultiple
	}
	if len(values) == 0 {
		return netip.Addr{}, false, InvalidIdentityMissing
	}
	raw := strings.TrimSpace(values[0])
	if raw == "" {
		return netip.Addr{}, false, InvalidIdentityMissing
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false, InvalidIdentityMalformed
	}
	if addr.Zone() != "" {
		return netip.Addr{}, false, InvalidIdentityZone
	}
	return addr.Unmap(), true, ""
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ip, ok, category := ParseRealIPWithCategory(r.Header)
	if !ok {
		w.WriteHeader(http.StatusOK)
		h.observe(RequestObservation{
			Outcome:                 AuthOutcomeInvalidIdentity,
			InvalidIdentityCategory: category,
			Duration:                time.Since(start),
		})
		return
	}
	userAgent := r.Header.Get(UserAgentHeader)
	decision := h.authorizer.Decide(ip, userAgent)
	if decision.Allowed {
		w.WriteHeader(http.StatusOK)
		h.observe(RequestObservation{
			Outcome:  AuthOutcomeAllow,
			Duration: time.Since(start),
		})
		return
	}
	w.Header().Set(RejectReasonHeader, decision.RejectReason)
	w.WriteHeader(http.StatusForbidden)
	h.observe(RequestObservation{
		Outcome:  AuthOutcomeDeny,
		Duration: time.Since(start),
	})
}

func (h *Handler) observe(observation RequestObservation) {
	if h == nil || h.observer == nil {
		return
	}
	h.observer.ObserveAuthRequest(observation)
}
