package http

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/ht4w5/nauthd/internal/domain/acl"
)

type recordingAuthorizer struct {
	called bool
	ip     netip.Addr
	uri    string
	ua     string
	reply  acl.Decision
}

func (a *recordingAuthorizer) Decide(ip netip.Addr, uri, userAgent string) acl.Decision {
	a.called = true
	a.ip = ip
	a.uri = uri
	a.ua = userAgent
	return a.reply
}

func requestAuth(t *testing.T, authorizer Authorizer, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/_nauthd_auth", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	NewHandler(authorizer, nil).ServeHTTP(rec, req)
	return rec
}

func TestHandlerPassesRealIPURIAndUserAgentVerbatim(t *testing.T) {
	authz := &recordingAuthorizer{reply: acl.Allow()}
	rec := requestAuth(t, authz, map[string]string{
		RealIPHeader:    "203.0.113.7",
		UserAgentHeader: "BadBot/1.0",
		URIHeader:       "../../a/../b?x=1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !authz.called {
		t.Fatal("authorizer was not called")
	}
	if authz.ip != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("ip = %v, want 203.0.113.7", authz.ip)
	}
	if authz.uri != "../../a/../b?x=1" {
		t.Fatalf("uri = %q, want verbatim header value", authz.uri)
	}
	if authz.ua != "BadBot/1.0" {
		t.Fatalf("ua = %q, want BadBot/1.0", authz.ua)
	}
}

func TestHandlerMissingURIHeaderIsEmpty(t *testing.T) {
	authz := &recordingAuthorizer{reply: acl.Allow()}
	rec := requestAuth(t, authz, map[string]string{
		RealIPHeader:    "203.0.113.7",
		UserAgentHeader: "Agent",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if authz.uri != "" {
		t.Fatalf("uri = %q, want empty string", authz.uri)
	}
}

func TestHandlerSetsBandwidthHeaderOnlyOnAllow(t *testing.T) {
	tests := []struct {
		name       string
		decision   acl.Decision
		wantStatus int
		wantBW     string
		wantReason string
	}{
		{
			name:       "allow with bandwidth",
			decision:   acl.AllowWithBandwidth(102400),
			wantStatus: http.StatusOK,
			wantBW:     "102400",
		},
		{
			name:       "allow without bandwidth",
			decision:   acl.Allow(),
			wantStatus: http.StatusOK,
			wantBW:     "",
		},
		{
			name:       "deny even with bandwidth value",
			decision:   acl.Decision{Allowed: false, RejectReason: "blocked", BandwidthLimit: 500},
			wantStatus: http.StatusForbidden,
			wantReason: "blocked",
			wantBW:     "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authz := &recordingAuthorizer{reply: tt.decision}
			rec := requestAuth(t, authz, map[string]string{
				RealIPHeader:    "203.0.113.7",
				UserAgentHeader: "Agent",
			})
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get(BandwidthLimitHeader); got != tt.wantBW {
				t.Fatalf("%s = %q, want %q", BandwidthLimitHeader, got, tt.wantBW)
			}
			if got := rec.Header().Get(RejectReasonHeader); got != tt.wantReason {
				t.Fatalf("%s = %q, want %q", RejectReasonHeader, got, tt.wantReason)
			}
		})
	}
}

func TestHandlerInvalidIdentitySkipsAuthorizerAndBandwidth(t *testing.T) {
	authz := &recordingAuthorizer{reply: acl.AllowWithBandwidth(999)}
	rec := requestAuth(t, authz, map[string]string{
		RealIPHeader: "not-an-ip",
		URIHeader:    "/x",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if authz.called {
		t.Fatal("authorizer was called for invalid identity")
	}
	if got := rec.Header().Get(BandwidthLimitHeader); got != "" {
		t.Fatalf("%s = %q, want absent", BandwidthLimitHeader, got)
	}
}
