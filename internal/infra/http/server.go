// Package http implements nauthd's nginx auth_request HTTP interface.
package http

import (
	"net/http"
	"net/netip"
	"strings"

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

type Handler struct {
	authorizer Authorizer
}

func NewHandler(authorizer Authorizer) *Handler {
	return &Handler{authorizer: authorizer}
}

// ParseRealIP extracts a single literal IP from Nauthd-Real-IP. It trims
// surrounding whitespace, rejects multiple header values, zones, ports,
// brackets, CIDR notation and comma lists, and unmaps IPv4-mapped IPv6.
func ParseRealIP(header http.Header) (netip.Addr, bool) {
	values := header.Values(RealIPHeader)
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	raw := strings.TrimSpace(values[0])
	if raw == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, ok := ParseRealIP(r.Header)
	if !ok {
		w.WriteHeader(http.StatusOK)
		return
	}
	userAgent := r.Header.Get(UserAgentHeader)
	decision := h.authorizer.Decide(ip, userAgent)
	if decision.Allowed {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set(RejectReasonHeader, decision.RejectReason)
	w.WriteHeader(http.StatusForbidden)
}
