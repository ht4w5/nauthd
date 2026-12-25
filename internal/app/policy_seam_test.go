package app

import "testing"

const policySeamConfig = `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
whitelist:
  cidrs:
    - "10.0.0.0/8"
sources:
  - name: deny-source
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "deny-rule"
policy:
  reason_regex: '^dsl-[a-z0-9-]+$'
  filter_macros:
    blocked_agent: 'agent keyword "blocked"'
  rules:
    - name: deny-admin
      filter: 'uri prefix "/admin" and not agent keyword "trusted"'
      deny:
        reason: "dsl-blocked"
    - name: throttle-media
      filter: 'uri prefix "/media/" and not src 10.0.0.0/8'
      allow:
        bandwidth: 102400
    - name: allow-media-after
      filter: 'uri prefix "/media/"'
      allow:
        bandwidth: 50
    - name: goto-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: legacy-deny
    - name: legacy-deny
      filter: 'uri prefix "/legacy/" and macro blocked_agent'
      deny:
        reason: "dsl-legacy-blocked"
    - name: legacy-fallback-allow
      filter: 'uri prefix "/legacy/"'
      allow:
        bandwidth: 777
`

func TestPolicySeamPipelineOrderAndActions(t *testing.T) {
	srv := startSeam(t, loadConfig(t, policySeamConfig))
	tests := []struct {
		name       string
		ip         string
		ua         string
		uri        string
		wantStatus int
		wantReason string
		wantBW     string
	}{
		{
			name:       "deny rule wins over DSL allow loopback media",
			ip:         "203.0.113.5",
			ua:         "Mozilla/5.0",
			uri:        "/media/video",
			wantStatus: 403,
			wantReason: "deny-rule",
		},
		{
			name:       "whitelist skips DSL deny",
			ip:         "10.0.0.5",
			ua:         "Mozilla/5.0",
			uri:        "/admin/users",
			wantStatus: 200,
		},
		{
			name:       "invalid identity allows without DSL",
			ip:         "not-an-ip",
			ua:         "Mozilla/5.0",
			uri:        "/admin/users",
			wantStatus: 200,
		},
		{
			name:       "DSL early allow with first matching bandwidth",
			ip:         "198.51.100.1",
			ua:         "Mozilla/5.0",
			uri:        "/media/video",
			wantStatus: 200,
			wantBW:     "102400",
		},
		{
			name:       "DSL deny reason",
			ip:         "198.51.100.1",
			ua:         "Mozilla/5.0",
			uri:        "/admin/users",
			wantStatus: 403,
			wantReason: "dsl-blocked",
		},
		{
			name:       "DSL agent negation allows trusted admin",
			ip:         "198.51.100.1",
			ua:         "trusted",
			uri:        "/admin/users",
			wantStatus: 200,
		},
		{
			name:       "goto target filter true denies with target reason",
			ip:         "198.51.100.1",
			ua:         "blocked",
			uri:        "/legacy/page",
			wantStatus: 403,
			wantReason: "dsl-legacy-blocked",
		},
		{
			name:       "goto target filter false continues after target",
			ip:         "198.51.100.1",
			ua:         "normal",
			uri:        "/legacy/page",
			wantStatus: 200,
			wantBW:     "777",
		},
		{
			name:       "fall-off-end defaults to allow",
			ip:         "198.51.100.1",
			ua:         "Mozilla/5.0",
			uri:        "/other",
			wantStatus: 200,
		},
		{
			name:       "missing URI header is empty and defaults to allow",
			ip:         "198.51.100.1",
			ua:         "Mozilla/5.0",
			wantStatus: 200,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var headers []string
			if tt.uri != "" {
				headers = append(headers, "Nauthd-URI", tt.uri)
			}
			res := requestAuth(t, nil, "GET", srv.URL+"/", tt.ip, tt.ua, headers...)
			if res.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d (reason %q)", res.status, tt.wantStatus, res.rejectReason)
			}
			if res.rejectReason != tt.wantReason {
				t.Fatalf("reject reason = %q, want %q", res.rejectReason, tt.wantReason)
			}
			if res.bandwidthLimit != tt.wantBW {
				t.Fatalf("bandwidth limit = %q, want %q", res.bandwidthLimit, tt.wantBW)
			}
			if res.body != "" {
				t.Fatalf("body = %q, want empty", res.body)
			}
		})
	}
}

func TestPolicySeamURIVerbatiim(t *testing.T) {
	srv := startSeam(t, loadConfig(t, `
server:
  listen: "127.0.0.1:0"
log:
  level: error
  output: stderr
sources:
  - name: empty
    type: inline
    entries:
      - cidr: "192.0.2.1/32"
        reason: "unused"
policy:
  rules:
    - name: reject-dotdot
      filter: 'uri keyword ".."'
      deny:
        reason: "verbatim-dotdot"
`))
	// Present header is used verbatim (not normalized or rejected): URI
	// predicates see the literal value, including a leading non-slash form.
	res := requestAuth(t, nil, "GET", srv.URL+"/", "198.51.100.1", "agent", "Nauthd-URI", "../raw")
	if res.status != 403 || res.rejectReason != "verbatim-dotdot" {
		t.Fatalf("status=%d reason=%q, want 403 verbatim-dotdot", res.status, res.rejectReason)
	}
	// Query is not stripped by nauthd; nginx sends $uri, but if present in the
	// header it is inspected verbatim.
	res = requestAuth(t, nil, "GET", srv.URL+"/", "198.51.100.1", "agent", "Nauthd-URI", "/a/../b?x=1")
	if res.status != 403 || res.rejectReason != "verbatim-dotdot" {
		t.Fatalf("status=%d reason=%q, want 403 verbatim-dotdot", res.status, res.rejectReason)
	}
}
