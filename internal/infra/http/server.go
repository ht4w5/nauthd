// Package http implements nauthd's nginx auth_request HTTP interface.
package http

import (
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/ht4w5/nauthd/internal/domain/acl"
	"github.com/ht4w5/nauthd/internal/domain/client"
)

const (
	RealIPHeader         = "Nauthd-Real-IP"
	UserAgentHeader      = "Nauthd-User-Agent"
	URIHeader            = "Nauthd-URI"
	RejectReasonHeader   = "Nauthd-Reject-Reason"
	BandwidthLimitHeader = "Nauthd-Bandwidth-Limit"
)

// Precomputed canonical net/http header map keys keep wire spellings stable
// without re-canonicalizing header names on every request.
var (
	canonicalRealIPHeader         = textproto.CanonicalMIMEHeaderKey(RealIPHeader)
	canonicalUserAgentHeader      = textproto.CanonicalMIMEHeaderKey(UserAgentHeader)
	canonicalURIHeader            = textproto.CanonicalMIMEHeaderKey(URIHeader)
	canonicalRejectReasonHeader   = textproto.CanonicalMIMEHeaderKey(RejectReasonHeader)
	canonicalBandwidthLimitHeader = textproto.CanonicalMIMEHeaderKey(BandwidthLimitHeader)
)

type Authorizer interface {
	Decide(identity client.Identity) acl.Decision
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

func NewHandler(authorizer Authorizer, observer Observer) *Handler {
	return &Handler{authorizer: authorizer, observer: observer}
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
	values := header[canonicalRealIPHeader]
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
	timed := h != nil && h.observer != nil
	var start time.Time
	if timed {
		start = time.Now()
	}
	ip, ok, category := ParseRealIPWithCategory(r.Header)
	if !ok {
		w.WriteHeader(http.StatusOK)
		h.observe(RequestObservation{
			Outcome:                 AuthOutcomeInvalidIdentity,
			InvalidIdentityCategory: category,
			Duration:                h.elapsedSince(start, timed),
		})
		return
	}
	identity := client.Identity{
		IP:        ip,
		URI:       firstHeaderValue(r.Header, canonicalURIHeader),
		UserAgent: firstHeaderValue(r.Header, canonicalUserAgentHeader),
	}
	decision := h.authorizer.Decide(identity)
	if decision.Allowed {
		if decision.BandwidthLimit > 0 {
			w.Header()[canonicalBandwidthLimitHeader] = []string{
				strconv.FormatInt(decision.BandwidthLimit, 10),
			}
		}
		w.WriteHeader(http.StatusOK)
		h.observe(RequestObservation{
			Outcome:  AuthOutcomeAllow,
			Duration: h.elapsedSince(start, timed),
		})
		return
	}
	w.Header()[canonicalRejectReasonHeader] = []string{decision.RejectReason}
	w.WriteHeader(http.StatusForbidden)
	h.observe(RequestObservation{
		Outcome:  AuthOutcomeDeny,
		Duration: h.elapsedSince(start, timed),
	})
}

func firstHeaderValue(header http.Header, canonicalKey string) string {
	if values := header[canonicalKey]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func (h *Handler) elapsedSince(start time.Time, timed bool) time.Duration {
	if !timed {
		return 0
	}
	return time.Since(start)
}

func (h *Handler) observe(observation RequestObservation) {
	if h == nil || h.observer == nil {
		return
	}
	h.observer.ObserveAuthRequest(observation)
}
