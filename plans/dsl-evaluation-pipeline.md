# DSL evaluation pipeline after deny Rules

## Context

nauthd currently decides each request from the Client identity: a global CIDR
Whitelist allows first, then matching CIDR and exact User-Agent Rules deny with a
merged Reject reason, and everything else is allowed by default.

We want an additional, configurable DSL pipeline that runs **after** the deny
Rules are evaluated. It inspects source IP, URI path, and User-Agent, supports
boolean logical combinations, defaults to allow, and can return early
allow/deny. An allow action may optionally delegate a per-request bandwidth
limit to nginx through a response header.

## Confirmed decisions

- Pipeline order: invalid identity → allow; Whitelist → allow; deny Rules →
  deny; only when no deny Rule matched, evaluate the DSL. DSL `allow`/`deny`
  short-circuits the DSL, not the earlier deny Rules. Whitelisted requests skip
  the DSL.
- DSL policy is configured inline in `config.yaml` only (no Source/refresh).
- Rules are a YAML list; each rule has a `filter` (boolean filter language)
  and exactly one action key named `allow`, `deny`, or `goto` holding its
  action settings. If a filter does not match, evaluation continues to the
  next rule; after the last rule, the default is allow.
- Filter language: fields `src`, `uri`, `agent`; `and`/`or`/`not`; parentheses;
  `src <CIDR>`; and `prefix`/`suffix`/`keyword`/`regex` on `uri` and `agent`.
  The filter is a boolean expression; there is no `return` keyword, no boolean
  literal, and no `if`/`else`. Control flow is handled by rule order and
  `goto`.
- `goto` jumps to a named rule and evaluates that rule's filter.
- First matching `allow` supplies the bandwidth limit (bytes per second); it is
  emitted only on an allowed response when set.
- URI input is path only, no query, forwarded by nginx as `Nauthd-URI` (`$uri`).
  If the header exists, use its value verbatim; if absent, use the empty string.
- Regex uses Go RE2 (`regexp`), case-sensitive by default. Deny reasons must
  satisfy the existing Reason rules and optional `policy.reason_regex`.

## Approach

### 1. YAML policy schema

Add a strict top-level `policy` section to `config.Config`:

```yaml
policy:
  reason_regex: '^dsl-[a-z0-9-]+$' # optional narrowing regex for deny reasons
  rules:
    - name: block-bad-bot
      filter: '(uri prefix "/admin" and not agent keyword "trusted") or agent regex "^BadBot/"'
      deny:
        reason: "dsl-blocked"

    - name: throttle-internal-media
      filter: 'uri prefix "/media/" and not src 10.0.0.0/8'
      allow:
        bandwidth: 102400 # bytes per second

    - name: route-legacy
      filter: 'uri prefix "/legacy/"'
      goto:
        rule: legacy-rule
```

Validation at config load (`--dry-run` and startup):

- `policy` and `policy.rules` are optional; absent/empty means no DSL (default
  allow). Unknown keys are rejected by strict YAML decoding.
- `policy.reason_regex`, when present, must compile as a Go RE2 regex and narrows
  accepted DSL deny reasons.
- Rule `name` non-empty and unique; `filter` non-empty and compiles.
- Exactly one of `allow`, `deny`, or `goto` is present per rule (no generic
  `action`/`params` wrapper):
  - `allow`: optional `bandwidth`, positive integer bytes/sec; no other keys.
  - `deny`: required `reason`, must satisfy `acl.ValidReason` and
    `policy.reason_regex`; no other keys.
  - `goto`: required `rule`, naming an existing rule; no other keys.
- If a rule's filter does not match, move to the next rule; if there is no next
  rule, default to allow.
- Reject static `goto` cycles and duplicate target names; runtime evaluation
  also guards against excessive steps.

### 2. Filter language (`internal/domain/policy`)

Boolean filter expressions compiled once to an AST:

```text
filter    := or_expr
or_expr   := and_expr ("or" and_expr)*
and_expr  := not_expr ("and" not_expr)*
not_expr  := "not" not_expr | primary
primary   := "(" filter ")" | predicate
predicate := "src" CIDR
           | ("uri" | "agent") ("prefix" | "suffix" | "keyword" | "regex") STRING
```

- `src` compares the request IP against a CIDR prefix, normalised with
  `acl.ParsePrefix` so IPv4-mapped IPv6 addresses match IPv4 prefixes
  consistently.
- `uri`/`agent` string operations are case-sensitive; `prefix`/`suffix` are
  literal starts/ends-with, `keyword` is substring containment, `regex` is
  compiled with Go `regexp` (RE2) and matched unanchored.
- The filter is a pure boolean expression: there is no `return` keyword, no
  `true`/`false` literal, and no `if`/`else`. Control flow comes only from
  advancing to the next rule and from `goto`. Precedence: `not` > `and` > `or`;
  parentheses override.
- String literals support both quoting styles:
  - double-quoted `"..."` with backslash escapes (`\"`, `\\`, `\n`, `\t`, `\r`);
  - single-quoted `'...'` where a literal single quote is escaped by doubling it
    (`''`); other characters are literal.
  Invalid CIDRs, regexes, and escapes fail config validation.

### 3. Evaluation pipeline

- Extend the auth path to carry the URI path: read a new request header
  `Nauthd-URI`. If the header exists, use its value verbatim; if absent, use the
  empty string. No trimming or path validation; missing header just makes URI
  predicates not match, so the request continues to default allow.
- In `authorize.Service`, evaluate in order:
  1. Load the active Ruleset. If it reports Whitelist match → allow (skip DSL).
  2. If it reports a deny match → deny with the merged Reject reason (skip DSL).
  3. Otherwise evaluate the compiled policy with `{IP, URI, UserAgent}`.
     - No policy / no rule matched / fall-off-end → allow.
     - Rule filter true → execute its action:
       - `allow` → stop, allow, carry optional bandwidth.
       - `deny` → stop, deny with `deny.reason`.
       - `goto` → jump to `goto.rule`, evaluate its filter; if false, continue
         sequentially after the target rule.
     - Rule filter false → continue to the next rule; after the last rule →
       allow.
- HTTP handler: allow → `200`, set `Nauthd-Bandwidth-Limit: <bytes/sec>` only
  when bandwidth > 0; deny → `403` with `Nauthd-Reject-Reason` and never a
  bandwidth header. Existing allow/deny/invalid-identity metrics still apply.
- Deny reason from DSL is already validated against `acl.ValidReason` and
  `policy.reason_regex` and is a single Reason, so it is safe under the existing
  reject-reason byte cap.

### 4. Nginx wiring

- Forward `Nauthd-URI $uri;` in the auth subrequest location.
- Capture `$upstream_http_nauthd_bandwidth_limit` with `auth_request_set` in
  protected locations, and make it available to `limit_rate` (use a `map` with
  an empty default of `0` so unset limits do not produce an invalid
  `limit_rate` value). Document that limit is bytes/sec and applies only when
  nginx is configured to consume it.

## Files to modify

- New `internal/domain/policy/` — filter lexer/parser/AST/compiler/evaluator,
  rule/action types, validation, tests.
- `internal/domain/acl/ruleset.go` — expose Whitelist/deny/no-match outcome
  without duplicating trie lookups; keep `Match` behavior compatible.
- `internal/infra/config/config.go` + tests — strict `policy.rules` schema
  (`allow`/`deny`/`goto` action keys), `policy.reason_regex` validation, compile
  DSL policy, expose compiled program.
- `internal/app/authorize/service.go` + tests — accept URI, run Ruleset first
  (Whitelist/deny skip DSL), evaluate compiled policy, return optional bandwidth.
- `internal/app/compose.go` — build compiled policy from config and pass to
  authorize service.
- `internal/infra/http/server.go` + tests — read `Nauthd-URI` verbatim, set
  `Nauthd-Bandwidth-Limit` on allow only, wire URI into Authorizer.
- `deploy/nauthd_auth.conf`, `deploy/nauthd.conf`, `deploy/nginx.conf.example`,
  `docs/nginx-example.md` — `Nauthd-URI`, bandwidth capture/`limit_rate` wiring.
- `config.example.yaml` — documented `policy.rules` example.
- `scripts/verify-nginx-e2e.sh` — add DSL allow/deny/URI and bandwidth checks
  if nginx `limit_rate` variable behavior can be verified.
- `GLOSSARY.md`, `docs/adr/0004-policy-dsl-after-deny-rules.md` — define Policy
  and Policy rule (distinct from Ruleset) and record pipeline ordering, default
  allow, first-allow bandwidth, and goto semantics.

## Reuse

- `acl.ParsePrefix` / `NormalizePrefix` for CIDR parsing and IPv4-mapped
  canonicalisation.
- `acl.ValidReason` / existing Reason rules for DSL deny reasons, plus
  `policy.reason_regex` with the same RE2 narrowing semantics as Source
  `reason_regex`.
- Existing strict YAML `KnownFields(true)` and validation patterns in
  `internal/infra/config/config.go`.
- Existing header parsing style (`ParseRealIPWithCategory`) and HTTP response
  contract in `internal/infra/http/server.go`.
- Existing assembled HTTP seam helpers (`startSeam`, `writeConfig`) for
  end-to-end policy tests.
- Existing accept/deny metrics in `internal/infra/metrics/auth.go`; no new
  dependencies.

## Steps

- [x] Define `internal/domain/policy` types, filter grammar, parser, AST,
      evaluator, and compile-time validation (CIDRs, string escapes, regexes,
      unique names, action keys, goto target/cycle/depth checks).
- [x] Add domain tests for all predicates, IPv4/IPv6/IPv4-mapped prefixes,
      precedence/parentheses, quoted string escapes, goto chains/fallthrough,
      default allow, and invalid-program errors.
- [x] Add strict `policy` config section with `reason_regex`, parse/compile at
      load, and reject unknown/invalid fields with actionable errors.
- [x] Extend Ruleset/authorize pipeline to distinguish Whitelist vs deny vs no
      match, run deny Rules first, then policy on URI path, and return optional
      bandwidth with allow decisions.
- [x] Extend HTTP handler with verbatim `Nauthd-URI` input and
      `Nauthd-Bandwidth-Limit` on allow only; update Authorizer seam and metrics
      tests.
- [x] Update compose wiring to compile policy once and inject it into
      authorize.
- [x] Update nginx snippets, example config/docs, ADR, GLOSSARY, and e2e
      script.
- [x] Run `go test ./...`, `go test -race ./...`, dry-run config check, and
      nginx e2e verification.

## Verification

- Config tests cover absent/empty policy, valid rules, unknown keys, invalid
  filter syntax, invalid CIDR/escape/regex, duplicate names, missing/invalid
  goto targets, goto cycles, missing/multiple action keys, invalid action keys,
  invalid/empty reason, `policy.reason_regex` rejects unmatched deny reasons,
  and non-positive bandwidth.
- Domain tests assert boolean semantics directly and that filter false
  advances to the next rule with default allow after the last; rule order and
  `goto` provide control flow.
- Assembled HTTP seam tests assert: deny Rules win over DSL; Whitelist skips
  DSL; invalid identity allows; default allow without policy; DSL early allow
  with and without bandwidth; DSL deny reason header; bandwidth header absent
  on deny; missing `Nauthd-URI` treated as empty and present value used
  verbatim; goto target filter evaluated; first matching allow supplies limit.
- Nginx e2e (if practical) verifies `Nauthd-URI` sees path without query and
  `limit_rate` receives the captured bandwidth header; otherwise document the
  `limit_rate` wiring and verify via unit seam response headers.
