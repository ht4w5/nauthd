package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type policyDumpAllow struct {
	Bandwidth *int64 `json:"bandwidth"`
}

type policyDumpDeny struct {
	Reason string `json:"reason"`
}

type policyDumpGoto struct {
	Rule string `json:"rule"`
}

type policyDumpRule struct {
	Name   string           `json:"name"`
	Filter string           `json:"filter"`
	Allow  *policyDumpAllow `json:"allow"`
	Deny   *policyDumpDeny  `json:"deny"`
	Goto   *policyDumpGoto  `json:"goto"`
}

type policyDumpResponse struct {
	ReasonRegex  string            `json:"reason_regex"`
	FilterMacros map[string]string `json:"filter_macros"`
	Rules        []policyDumpRule  `json:"rules"`
}

func decodePolicyDump(t *testing.T, res adminResult) policyDumpResponse {
	t.Helper()
	dec := json.NewDecoder(bytes.NewBufferString(res.body))
	dec.DisallowUnknownFields()
	var got policyDumpResponse
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode /policy body %q: %v", res.body, err)
	}
	if dec.More() {
		t.Fatalf("decode /policy body %q: trailing JSON", res.body)
	}
	return got
}

func int64PtrForPolicyDump(v int64) *int64 { return &v }

func TestAdminPolicyDumpSchemaOrderAndContract(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
policy:
  reason_regex: '^dsl-[a-z-]+$'
  filter_macros:
    blocked_path: 'uri prefix "/blocked/"'
    bad_agent: 'agent keyword "bad-legacy"'
  rules:
    - name: deny-blocked
      filter: 'macro blocked_path and not src 10.0.0.0/8'
      deny:
        reason: "dsl-blocked"
    - name: throttle-media
      filter: 'uri prefix "/media/"'
      allow:
        bandwidth: 102400
    - name: allow-open
      filter: 'uri prefix "/open/"'
      allow: {}
    - name: route-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: deny-legacy
    - name: deny-legacy
      filter: 'uri prefix "/legacy/" and macro bad_agent'
      deny:
        reason: "dsl-legacy-blocked"
`, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	t.Cleanup(func() { app.stop(t) })

	res := requestAdmin(t, "GET", "http://"+adminAddr+"/policy")
	if res.status != 200 {
		t.Fatalf("GET /policy status = %d, want 200; body=%q", res.status, res.body)
	}
	if res.contentType != "application/json" {
		t.Fatalf("GET /policy Content-Type = %q, want application/json", res.contentType)
	}
	got := decodePolicyDump(t, res)
	want := policyDumpResponse{
		ReasonRegex: `^dsl-[a-z-]+$`,
		FilterMacros: map[string]string{
			"blocked_path": `uri prefix "/blocked/"`,
			"bad_agent":    `agent keyword "bad-legacy"`,
		},
		Rules: []policyDumpRule{
			{
				Name:   "deny-blocked",
				Filter: `macro blocked_path and not src 10.0.0.0/8`,
				Deny:   &policyDumpDeny{Reason: "dsl-blocked"},
			},
			{
				Name:   "throttle-media",
				Filter: `uri prefix "/media/"`,
				Allow:  &policyDumpAllow{Bandwidth: int64PtrForPolicyDump(102400)},
			},
			{
				Name:   "allow-open",
				Filter: `uri prefix "/open/"`,
				Allow:  &policyDumpAllow{},
			},
			{
				Name:   "route-legacy",
				Filter: `uri prefix "/legacy/"`,
				Goto:   &policyDumpGoto{Rule: "deny-legacy"},
			},
			{
				Name:   "deny-legacy",
				Filter: `uri prefix "/legacy/" and macro bad_agent`,
				Deny:   &policyDumpDeny{Reason: "dsl-legacy-blocked"},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GET /policy body = %#v, want %#v", got, want)
	}
	if strings.Contains(res.body, "null") {
		t.Fatalf("GET /policy body contains null: %s", res.body)
	}

	t.Run("query string returns same static snapshot", func(t *testing.T) {
		queryRes := requestAdmin(t, "GET", "http://"+adminAddr+"/policy?name=deny-blocked&format=json")
		if queryRes.status != 200 || queryRes.body != res.body {
			t.Fatalf("GET /policy with query = status %d body %q, want identical 200 body", queryRes.status, queryRes.body)
		}
	})

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		t.Run("method "+method, func(t *testing.T) {
			methodRes := requestAdmin(t, method, "http://"+adminAddr+"/policy")
			if methodRes.status != 405 {
				t.Fatalf("%s /policy status = %d, want 405; body=%q", method, methodRes.status, methodRes.body)
			}
			if methodRes.allow != "GET" {
				t.Fatalf("%s /policy Allow = %q, want GET", method, methodRes.allow)
			}
		})
	}
	for _, path := range []string{"/", "/unknown", "/policy/", "/policy/extra"} {
		t.Run("path "+path, func(t *testing.T) {
			pathRes := requestAdmin(t, "GET", "http://"+adminAddr+path)
			if pathRes.status != 404 {
				t.Fatalf("GET %s status = %d, want 404; body=%q", path, pathRes.status, pathRes.body)
			}
		})
	}
}

func TestAdminPolicyDumpEmptyDefaults(t *testing.T) {
	adminAddr := freeAddr(t)
	cfgPath := writeConfig(t, fmt.Sprintf(`
server:
  listen: "127.0.0.1:1"
log:
  level: error
  output: stderr
admin:
  listen: %q
sources:
  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
`, adminAddr))
	app := startRunServer(t, cfgPath, nil)
	t.Cleanup(func() { app.stop(t) })

	res := requestAdmin(t, "GET", "http://"+adminAddr+"/policy")
	if res.status != 200 {
		t.Fatalf("GET /policy status = %d, want 200; body=%q", res.status, res.body)
	}
	if res.contentType != "application/json" {
		t.Fatalf("GET /policy Content-Type = %q, want application/json", res.contentType)
	}
	got := decodePolicyDump(t, res)
	want := policyDumpResponse{
		ReasonRegex:  "",
		FilterMacros: map[string]string{},
		Rules:        []policyDumpRule{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GET /policy body = %#v, want %#v", got, want)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(res.body), &raw); err != nil {
		t.Fatalf("decode /policy body %q: %v", res.body, err)
	}
	if string(raw["rules"]) != "[]" {
		t.Fatalf("rules JSON = %q, want []", raw["rules"])
	}
	if string(raw["filter_macros"]) != "{}" {
		t.Fatalf("filter_macros JSON = %q, want {}", raw["filter_macros"])
	}
	if strings.Contains(res.body, "null") {
		t.Fatalf("GET /policy body contains null: %s", res.body)
	}
}
