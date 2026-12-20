# nauthd — Nginx Auth Daemon (skeleton)

## Context

Greenfield Go service (`github.com/ht4w5/nauthd`, Go 1.27.4). It is an upstream for
nginx `auth_request`: nginx sends each request's client IP and User-Agent, and nauthd
answers allow/deny (plus a reason header for nginx logging on deny).

Access rules come from multiple upstream ACL sources in different formats, fetched on a
fixed interval, merged into one in-memory ruleset, and swapped in atomically.

Design constraints: DDD layering (`domain` / `app` / `infra`), Go standard `net/http`
with HTTP/2 support (h2c for cleartext), pflag for CLI, zerolog for
logging, YAML config.

## 1. Nginx contract

**Request (nauthd inspects only these):**
- `Nauthd-Real-IP` — client IP, set explicitly by nginx. nauthd does not inspect the
  socket peer, `X-Forwarded-For`, or `X-Real-IP`.
- `Nauthd-User-Agent` — user agent string, set by nginx (normally `$http_user_agent`).

Bad/missing headers are treated as not-matched → **allow**:
- Missing or unparseable `Nauthd-Real-IP` → allow immediately (no CIDR/whitelist match
  attempted).
- Missing/empty `Nauthd-User-Agent` → treated as empty string (matches no configured
  non-empty UA; IP rules still apply).

**Response:**
- `200` — allow
- `403` — deny
- `Nauthd-Reject-Reason: <reason>` — set on `403` only; colon-delimited list of all
  matching reasons (see §2.4)
- no response body

**Failure policy:** nauthd always serves with whatever ruleset it currently has (may be
empty at startup → allow, since rules are a denylist). No initial-fetch gate, no
fail-closed. If nauthd itself is unreachable, nginx must fall back to allow-all (see
§5 config).

## 2. ACL sources

Every source has:
- `name` (unique)
- `type`: `inline` | `http`
- `format` (http sources only): `simple` | `bandage-v0`
- `reason_regex` + `reason_regex_fallback` (all types): optional Go RE2 regex each
  candidate reason must match; if `reason_regex` is set, `reason_regex_fallback` is
  **required** (validated at config load). Any reason that fails the regex (or is
  missing/empty when the regex is configured) is replaced by the fallback reason. Rules
  are never dropped for reason correctness — the entry always lives. Guards the header
  value against malformed/oversized/injection content.
- `max_bytes`: size limit; fetch exceeding it fails the refresh (OOM guard)
- `timeout`, `retries`: optional per-source overrides of `refresh.http` defaults
- Inline sources carry `entries` (§2.3).

There is no precedence ordering: every matching deny rule contributes its reason(s) to
the merged reason set.

### 2.1 `simple` format (see `/tmp/report.json`)

Top-level object:
- `findings[]` — IP/CIDR deny rules: `target` is an IP or CIDR; reasons come from
  `reasons` (array; each element validated by `reason_regex`; fallback:
  split `reasons_str` on `:`).
- `findings_ua[]` — UA deny rules: `target` is an exact UA string; reasons as above.
- `findings_whitelisted[]` — ignored (whitelist comes only from config).
- All other fields (`metrics`, `tags`, timestamps, etc.) ignored.

### 2.2 `bandage-v0` format (see `/tmp/reports-bandage.json`)

Top-level object with `version: 0` (reject unknown versions). `reports[]`:
- Take only reports with `penalty.action == "reject"`; ignore all other actions
  (`drop`, `limit-bandwidth`, …).
- `target` is an IP or CIDR → deny CIDR rule.
- Reason is `report.reason`, validated by `reason_regex`.
- Ignore `rule`, `chain`, timestamps, expiry, tracker, sample.
  *(Open item: whether `expires_at` in the past should be skipped — currently ignored.)*

### 2.3 `inline`

Per-entry rules in config; each entry is exactly one of `cidr` or `user_agent`, with its
own `reason`:

```yaml
entries:
  - cidr: "203.0.113.0/24"
    reason: "static-cidr-block"
  - user_agent: "BadBot/1.0"
    reason: "static-ua-block"
```

`reason_regex` (if set on the source) validates each entry's reason too, replacing
non-matching values with `reason_regex_fallback`.

### 2.4 Merging and matching semantics

Pure denylist with a global whitelist:
1. If client IP is missing/unparseable → **allow**.
2. If client IP matches a CIDR in `whitelist.cidrs` → **allow** (whitelist wins over
   every deny rule).
3. Collect all deny reasons matching the request:
   - CIDR rules: every rule whose prefix contains the client IP (IPv4, IPv6,
     IPv4-in-IPv6 normalised via `net/netip`).
   - UA rules: exact, case-sensitive string equality.
4. If none match → **allow**.
5. Otherwise **deny**; reason header = all matched reasons deduplicated and sorted
   lexicographically, joined with `:`. Empty reasons are impossible: every entry is
   retained, and invalid/missing reasons are replaced by `reason_regex_fallback`
   (required at config load whenever `reason_regex` is set).

Overlapping rules within a source or across sources merge: the reason set is the union
of all matching rules' reasons. Merge happens at refresh time; the whole set is built
into an immutable `RuleSet` and swapped all-or-nothing. Any source
fetch/parse/size error or transport error aborts the whole refresh; the last-good
`RuleSet` stays in place (logged at error level). Refresh runs on a fixed interval plus
once at startup in the background. No hot reload of config.

### 2.5 Index design (evaluated)

Goal: O(match) lookup returning a **pre-computed** colon-delimited reason string for the
request's IP/UA, with no per-request reason building.

- **CIDR → binary prefix trie (radix over 32/128 bit address)** — recommended. Build
  once per refresh from all deny CIDR rules:
  - Insert each `netip.Prefix`'s bits into a bit-trie; each terminal node stores the
    set of reasons for that exact prefix.
  - DFS the trie propagating the ancestor reason set; at each node compute the final
    sorted/deduped/joined reason string for "prefixes covering this node" and memoize
    it (identical strings shared). Lookup walks the client address bits, tracking the
    deepest reached node, and returns that node's pre-built string in ≤32/128 steps
    (no map allocations, no prefix scans).
  - Same structure for `whitelist.cidrs` (boolean terminal) checked first.
  - Alternative considered: sorted `[]netip.Prefix` with linear scan or per-prefix-length
    maps — slower O(n) or allocation-heavy lookups; rejected. Memory: ~bits-per-prefix
    nodes for inserted rules (mitigated by path compression / node sharing; if rule
    counts stay in the thousands, plain bit-trie is fine and simple).
- **User-Agent → `map[string]string` from exact UA to pre-built reason string** —
  recommend **not** building a separate string trie. Matching is exact string equality
  only (no prefix/wildcard semantics), and Go's map is already a hash trie with
  O(len(ua)) lookup; a radix/string trie adds build/space cost and helps nothing.
  Revisit only if prefix/glob UA matching is introduced later.
- Immutability: both structures are built during refresh, never mutated after swap, so
  concurrent readers are lock-free under an `atomic.Pointer[acl.RuleSet]`.

## 3. Config file (YAML)

Example — please annotate field names/defaults:

```yaml
server:
  listen: "0.0.0.0:8080"

log:
  level: info            # debug|info|warn|error
  output: stderr         # stderr|stdout or a file path (default stderr)

refresh:
  interval: 60s
  http:                  # global defaults for http sources; per-source overrides allowed
    timeout: 10s
    retries: 2
    max_bytes: 8388608   # 8 MiB default per-source cap
    user_agent: ""            # default: identity.UserAgent(); override optional

whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "192.168.0.0/16"

sources:
  - name: upstream-simple
    type: http
    format: simple
    url: "https://acl-a.example/report.json"
    max_bytes: 8388608
    timeout: 15s
    retries: 3
    reason_regex: '^[a-z0-9._:-]+$'
    reason_regex_fallback: "invalid-reason"

  - name: upstream-bandage
    type: http
    format: bandage-v0
    url: "https://acl-b.example/reports.json"
    reason_regex: '^[a-z0-9._:-]+$'
    reason_regex_fallback: "invalid-reason"
    tls:                 # optional; ca_cert/cert/key enables mTLS
      ca_cert: /etc/nauthd/ca.pem
      cert: /etc/nauthd/client.pem
      key: /etc/nauthd/client.key

  - name: static-block
    type: inline
    reason_regex: '^[a-z0-9._:-]+$'
    reason_regex_fallback: "invalid-reason"
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "static-ua-block"
```

HTTP sources support plain HTTP or HTTPS; HTTPS may use mTLS via `ca_cert`, `cert`,
`key`. No auth headers. Defaults: `log.output: stderr`, `log.level: info`,
`refresh.interval: 60s`, `refresh.http.timeout: 10s`, `retries: 2`, `max_bytes: 8 MiB`.
Fetch uses `io.LimitReader(max_bytes+1)`; if the limit is hit the source fails.
`refresh.http.user_agent` defaults to `identity.UserAgent()` from the `identity` package
(see §4.1).

## 4. CLI (pflag, https://github.com/spf13/pflag)

```
nauthd [flags]

  -c, --config string       path to YAML config file (default "./config.yaml")
      --listen string       override server.listen from config
      --log-level string    zerolog level: debug|info|warn|error (default "info")
      --log-format string   json|console (default "json")
  -d, --dry-run             load and validate config, then exit (no server, no fetch)
  -t, --test-sources        fetch + parse all configured http sources once, print
                            per-source result counts/errors, then exit (nonzero on error)
      --version             print identity summary/version and exit
```

Help output is pflag's built-in usage (`FlagSet.Parse` + `PrintDefaults`); no
hand-rolled help formatting/wording.

### 4.1 Application identity (`internal/identity`)

Follows the "application identity" pattern
(https://ht4w5.github.io/blog/go-miscellaneous-patterns/#application-identity):
`internal/identity/identity.go` with linker-injected vars (`name`, `version`, `commit`,
`buildDate`, `dirtyFlag`) and derived accessors `Name()`, `Version()`, `Commit()`,
`BuildDate()`, `Dirty()`, `IsDirty()`, `GoVersion()`, `Platform()`, `Summary()`,
`UserAgent()`; `userAgent = name + "/" + version + " (GOOS; GOARCH) " + goVersion +
" commit/" + commit`.

- Makefile injects values with `-ldflags "-X .../internal/identity.version=... -X ..."`:
  version from `git describe`, commit from `git rev-parse`, buildDate from UTC timestamp,
  dirtyFlag from `git status --porcelain`; `name` defaults to `nauthd` via the variable
  in the package or `-X`.
- `--version` prints `identity.Summary()`; default HTTP `user_agent` is
  `identity.UserAgent()`.
- Makefile targets: `build`, `test`, `test-race`, `lint` (go vet/gofmt if available),
  `run`, `dry-run`, `test-sources`, `clean`; variables for VERSION/COMMIT/BUILD_DATE/
  DIRTY/LDFLAGS.

## 5. Nginx example config

```nginx
upstream nauthd {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 80;
    http2 on;
    server_name mirror.example;

    # Auth subrequest: 200 = allow, 403 = deny, 500/502/503/504 = allow (fail-open)
    location = /_nauthd_auth {
        internal;
        proxy_pass http://nauthd;
        proxy_http_version 2;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Nauthd-Real-IP $remote_addr;
        proxy_set_header Nauthd-User-Agent $http_user_agent;
        proxy_connect_timeout 1s;
        proxy_read_timeout 2s;

        proxy_intercept_errors on;
        error_page 500 502 503 504 = @nauthd_allow;
    }

    location @nauthd_allow {
        internal;
        return 200;
    }

    location / {
        auth_request /_nauthd_auth;
        auth_request_set $nauthd_reject_reason $upstream_http_nauthd_reject_reason;
        proxy_pass http://backend;
    }
}
```

Log format (outside `server`) to record the reject reason:

```nginx
log_format nauthd '$remote_addr "$request" $status '
                  'reason="$upstream_http_nauthd_reject_reason"';
access_log /var/log/nginx/access.log nauthd;
```

Behaviour: same `/_nauthd_auth` can be used by any `server`/`location` via
`auth_request /_nauthd_auth;`; denied requests get nginx's 403, nauthd outage falls open
to allow-all.

HTTP/2 notes for implementation verification:
- nauthd's `net/http` server serves both HTTP/1.1 and HTTP/2 cleartext (`h2c` via
  `golang.org/x/net/http2/h2c` wrapping the handler) so the config above works without
  TLS; HTTP/2 over TLS (ALPN) also works automatically if TLS is terminated in nauthd
  later.
- *Verify `proxy_http_version 2;` / `http2 on;` support in the target nginx version
  (nginx ≥1.25.1 syntax; `proxy_http_version 2` may not be available in nginx OSS —
  if not, keep HTTP/1.1 upstream as the fallback while nauthd still speaks h2c).*
- *Verify `error_page` on the internal auth subrequest produces fail-open allow; adjust
  fallback form during implementation if needed.*

## 6. Architecture (DDD)

```
cmd/nauthd/main.go             # composition root: flags, config, wiring, signals
internal/
  domain/acl/                  # pure domain, no infra deps
    rule.go                    # Rule{Kind CIDR|UA, Prefix/UA, Reasons []string}
    reasons.go                 # reason validation/filtering/dedup/sort/join helpers
    ipindex.go                 # CIDR bit-trie, whitelist + deny with pre-built reason strings
    uaindex.go                 # exact UA map -> pre-built reason string
    ruleset.go                 # immutable RuleSet, Match(ip, ua) Decision
    ..._test.go
  app/
    authorize/                 # use case: Decide(ip, ua) -> Decision (allow/deny, reason)
    refresh/                   # use case: fetch all sources, parse, merge, build indexes, swap
    store/                     # Store holding atomic.Pointer[acl.RuleSet]
  infra/
    http/                      # net/http handler (h2c-capable) + tests
    aclsource/                 # source port impls: http fetcher (mTLS), inline; parsers
                               #   simple + bandage-v0, size limit, reason_regex
    config/                    # YAML load + validation
  identity/                    # application identity (linker-injected vars, UserAgent)
```

- `domain/acl`: rule/prefix/UA matching, reason-set union/dedup/sort/join, trie index
  construction and lookup, `Decision` type. No imports outside stdlib.
- `app/authorize`: depends on a `RuleSetReader` interface (satisfied by `app/store`);
  no HTTP types.
- `app/refresh`: depends on a `Source` interface returning domain rules (or parse errors);
  validates/filters reasons, builds new `RuleSet` indexes, `Store.Swap`. All-or-nothing;
  errors keep old. Background initial fetch; always serve current ruleset.
- `infra/http`: `net/http` handler reads `Nauthd-Real-IP`/`Nauthd-User-Agent`, calls
  `authorize`, writes 200 or 403 + `Nauthd-Reject-Reason`; wrapped with h2c handler.
- `infra/aclsource`: HTTP fetch with context timeout, retries, `LimitReader`,
  plain/mTLS client, configured `format`, `reason_regex` per source; parsers return
  `[]acl.Rule`; inline source builds rules from `entries`.
- `infra/config`: YAML structs, defaults, validation (unique names, required fields,
  format enum, non-empty URLs, cert/key pairs, valid regexes, `reason_regex_fallback`
  required whenever `reason_regex` is set).
- `store`: `atomic.Pointer[acl.RuleSet]`; readers `Load()`, refresher `Store()`; zero
  locks on request path.

## 7. Files to create

- `cmd/nauthd/main.go`
- `internal/domain/acl/{rule,reasons,ipindex,uaindex,ruleset}.go` + tests
- `internal/app/authorize/service.go` + tests
- `internal/app/refresh/service.go` + tests
- `internal/app/store/store.go` + tests
- `internal/infra/http/server.go` + tests
- `internal/infra/aclsource/{source.go,http.go,inline.go,simple.go,bandage.go}` +
  fixture tests (`testdata/`)
- `internal/infra/config/config.go` + tests
- `internal/identity/identity.go` + tests
- `Makefile`
- `config.example.yaml`
- `deploy/nginx.conf.example`

## 8. Steps

- [ ] Add deps: `pflag`, `zerolog`, `yaml.v3`, `golang.org/x/net/http2` (h2c)
- [ ] `internal/identity` package (linker-injected vars, Summary/UserAgent accessors) and
      `Makefile` with ldflags, build/test/lint/run/dry-run/test-sources targets
- [ ] Domain rule types, reason fallback/dedup/sort/join, IPv4/IPv6/IPv4-in-IPv6
      prefix matching, exact UA matching
- [ ] CIDR bit-trie build/lookup with pre-computed per-node reason strings (plus
      whitelist trie); exact UA map index
- [ ] `Store` with `atomic.Pointer` + race test
- [ ] Parsers: `simple` (`findings` + `findings_ua`, `reasons[]` with `reasons_str`
      fallback), `bandage-v0` (version check, only `penalty.action == "reject"`),
      per-source `reason_regex` replacement with required `reason_regex_fallback`,
      size limits in HTTP fetcher
- [ ] Inline source with per-entry reasons
- [ ] HTTP source: timeout, retries, max_bytes, plain/mTLS
- [ ] Refresh loop: ticker, all-or-nothing merge/build/swap, keep last-good on any
      error, background initial fetch, always-serve semantics
- [ ] `net/http` handler (+ h2c) + `authorize` use case (headers, statuses, reason
      header, bad/missing header → allow)
- [ ] Config loading/validation/defaults, pflag parsing with built-in help, zerolog
      setup (level + output dest), graceful shutdown
- [ ] CLI modes: `--dry-run` (validate config only, exit code), `--test-sources`
      (fetch + parse all sources once, report counts/errors, nonzero on error),
      `--version` (identity summary); default config `./config.yaml`
- [ ] Example config + nginx config with fail-open auth_request (HTTP/2; verify nginx
      directives during implementation)
- [ ] Tests covering reason merging/colon join, trie overlap lookups, whitelist,
      parsers, `reason_regex`, size limit, refresh failure, handler contract, atomic
      swap under `-race`, h2c request handling

## 9. Verification

- `go test ./...` and `go test -race ./...`
- Fixture parsers from small snapshots of the two report shapes (incl. UA findings,
  whitelist section ignored, bandage `drop`/`limit-bandwidth` ignored, `reject` kept,
  invalid/missing reasons replaced by `reason_regex_fallback`, entries never dropped)
- Reason tests: overlapping CIDRs within/across sources produce union, deduped, sorted
  colon-joined string; UA exact matches; whitelist beats deny; bad/missing
  `Nauthd-Real-IP` → allow
- Handler test: sets `Nauthd-Real-IP`/`Nauthd-User-Agent`, asserts 200/403 and
  `Nauthd-Reject-Reason`; never reads socket IP or `User-Agent`; HTTP/2 (h2c) client
  test
- Refresh test with `httptest` sources: success swaps, any failure keeps old ruleset,
  oversize body fails without OOM, first load failure leaves empty allow-all ruleset
- CLI tests: `--dry-run` accepts valid config / rejects invalid (e.g. `reason_regex`
  without fallback) with nonzero exit; `--test-sources` passes against `httptest`
  sources and reports failures per source; `--version` prints identity summary
- Makefile check: `make build` injects identity via ldflags; binary `--version` and
  outbound User-Agent reflect injected values
- Manual: run nauthd with example config, nginx sample, curl allow/deny paths and check
  access log reason; stop nauthd and confirm nginx fail-open allows
