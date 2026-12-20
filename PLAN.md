# nauthd — Nginx Auth Daemon (skeleton)

## Context

Greenfield Go service (`github.com/ht4w5/nauthd`, Go 1.27.4). It is an upstream for
nginx `auth_request`: nginx sends each request's client IP and User-Agent, and nauthd
answers allow/deny (plus a Reject reason for nginx logging on deny).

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

**Header parsing:**
- `Nauthd-Real-IP` is parsed strictly as a single literal IP via `net/netip` after
  trimming whitespace. Ports, brackets, CIDRs, comma lists, IPv6 zones, and multiple
  header values are bad. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unmapped to IPv4 so it
  matches IPv4 CIDRs/whitelist.
- Missing/unparseable/bad `Nauthd-Real-IP` → treated as not-matched → **allow**
  immediately (no CIDR/whitelist matching attempted).
- Missing/empty `Nauthd-User-Agent` → treated as empty string (matches no configured
  non-empty UA; IP rules still apply). Multiple header values: use the combined/first
  value per Go `Header.Get`; never parse as IP.

**Handler surface:** any HTTP method and any path accepted (nginx `proxy_pass` sends
whatever); request body ignored.

**Response:**
- `200` — allow
- `403` — deny
- `Nauthd-Reject-Reason: <reason>` — set on `403` only; deduplicated, sorted,
  colon-delimited list of matched reasons, bounded by `server.max_reject_reason_bytes`
  (see §2.4)
- no response body

**Failure policy:** nauthd always serves with whatever ruleset it currently has (may be
empty at startup → allow, since rules are a denylist). No initial-fetch gate, no
fail-closed. If nauthd itself is unreachable, nginx must fall back to allow-all (see
§5 config). See `docs/adr/0002-atomic-refresh-fail-open.md`.

## 2. ACL sources

Every source has:
- `name` (unique)
- `type`: `inline` | `http`
- `format` (http sources only): `simple` | `bandage-v0`
- `reason_regex` (optional, all types): Go RE2 regex each candidate reason must also
  match (narrows built-in validation, never widens it)
- `reason_fallback` (all types; defaults to source `name`): the reason used whenever a
  candidate reason is missing, empty, or fails built-in validation/`reason_regex`. Must
  itself pass built-in reason validation and, when `reason_regex` is set,
  `reason_regex`; otherwise config validation fails. Rules are never dropped for reason
  problems — the entry always lives.
- `max_bytes`: size limit; fetch exceeding it fails the refresh (OOM guard)
- `timeout`, `retries`: optional per-source overrides of `refresh.http` defaults
- Inline sources carry `entries` (§2.3).

**Built-in reason validation (always applies):** non-empty, printable ASCII
(0x21–0x7E), no colon (`:`), no CR/LF/control/whitespace, at most 256 bytes. `reason_regex`
can only narrow this. Guards the header value and the colon delimiter.

**Source payload vs entry errors:**
- Payload-level failures fail the source, aborting the whole refresh: non-200 response,
  transport error after retries, size limit exceeded, invalid JSON, wrong top-level
  shape, `bandage-v0` missing/wrong `version`, `simple` missing both `findings` and
  `findings_ua`.
- Per-entry problems skip only that entry with a warning log: unparseable/missing
  `target`, empty User-Agent target, wrong field type. Reasons are never a reason to
  skip (fallback applies).
- If a source has ≥1 raw entry and *all* entries are skipped, the refresh fails (does not
  silently drop the source's rules).

There is no precedence ordering: every matching deny rule contributes its reason(s) to
the merged reason set. See `docs/adr/0001-additive-reason-union.md`.

### 2.1 `simple` format (see `/tmp/report.json`)

Top-level object:
- `findings[]` — IP/CIDR deny rules: `target` is an IP or CIDR; reasons come from
  `reasons` (array; each element valid or replaced by `reason_fallback`; fallback:
  split `reasons_str` on `:` when `reasons` is absent).
- `findings_ua[]` — UA deny rules: `target` is an exact non-empty UA string; reasons as
  above.
- `findings_whitelisted[]` — ignored (whitelist comes only from config).
- All other fields (`metrics`, `tags`, timestamps, etc.) ignored.
- One of `findings`/`findings_ua` may be absent (treated empty); both absent is a
  payload error.

### 2.2 `bandage-v0` format (see `/tmp/reports-bandage.json`)

Top-level object with `version: 0` (missing/other version fails the payload). `reports[]`:
- Take only reports with `penalty.action == "reject"`; ignore all other actions
  (`drop`, `limit-bandwidth`, …).
- `target` is an IP or CIDR → deny CIDR rule.
- Reason is `report.reason`, validated with fallback as above.
- Ignore `rule`, `chain`, timestamps, expiry (`expires_at` is not evaluated), tracker,
  sample.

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

`reason` is validated by built-in validation and `reason_regex`; invalid values are
replaced by `reason_fallback` (config load does not fail for that reason alone).
Malformed entries (unparseable CIDR/missing fields) fail config validation.

### 2.4 Merging and matching semantics

Pure denylist with a global whitelist:
1. If client IP is missing/unparseable/bad → **allow**.
2. If client IP matches a CIDR in `whitelist.cidrs` → **allow** (whitelist wins over
   every deny rule).
3. Collect all deny reasons matching the request:
   - CIDR rules: every rule whose prefix contains the client IP (IPv4, IPv6,
     IPv4-in-IPv6 normalised via `net/netip`).
   - UA rules: exact, case-sensitive string equality.
4. If none match → **allow**.
5. Otherwise **deny**; deduplicate and sort matched reasons lexicographically, join
   with `:`, and include whole reasons in that order until adding the next would exceed
   `server.max_reject_reason_bytes` (default 2048). Reasons beyond the budget are
   omitted; at least the first reason always fits (≤256 bytes each).

Overlapping rules within a source or across sources merge: the reason set is the union
of all matching rules' reasons. Merge happens at refresh time; the whole set is built
into an immutable `RuleSet` and swapped all-or-nothing. Any source failure or transport
error aborts the whole refresh; the last-good `RuleSet` stays in place (logged at error
level). Refresh runs on a fixed interval plus once at startup in the background.
Refreshes are serialized: if a refresh is still running when the next tick fires, the
tick is skipped (no overlapping/queued refresh). No hot reload of config.

### 2.5 Index design (evaluated)

Goal: O(match) lookup returning a **pre-computed** colon-delimited reason string for the
request's IP/UA, with no per-request reason building.

- **CIDR → binary prefix trie (radix over 32/128 bit address)** — recommended. Build
  once per refresh from all deny CIDR rules:
  - Insert each `netip.Prefix`'s bits into a bit-trie; each terminal node stores the
    set of reasons for that exact prefix.
  - DFS the trie propagating the ancestor reason set; at each node compute the final
    sorted/deduped/joined reason string for "prefixes covering this node" (respecting
    the byte cap) and memoize it (identical strings shared). Lookup walks the client
    address bits, tracking the deepest reached node, and returns that node's pre-built
    string in ≤32/128 steps (no map allocations, no prefix scans).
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

```yaml
server:
  listen: "0.0.0.0:8080"
  max_reject_reason_bytes: 2048   # cap for Nauthd-Reject-Reason (default 2048)

log:
  level: info            # debug|info|warn|error
  output: stderr         # stderr|stdout or a file path (default stderr)

refresh:
  interval: 60s
  http:                  # global defaults for http sources; per-source overrides allowed
    timeout: 10s
    retries: 2           # extra attempts after the initial one (3 attempts total)
    max_bytes: 8388608   # 8 MiB default per-source cap
    user_agent: ""       # default: identity.UserAgent(); override optional

whitelist:
  cidrs:
    - "10.0.0.0/8"
    - "192.168.0.0/16"

sources:
  - name: simple-acl-source
    type: http
    format: simple
    url: "https://acl-a.example/report.json"
    max_bytes: 8388608
    timeout: 15s
    retries: 3
    reason_regex: '^[a-z0-9._-]+$'
    reason_fallback: "invalid-reason"

  - name: bandage-acl-source
    type: http
    format: bandage-v0
    url: "https://acl-b.example/reports.json"
    reason_regex: '^[a-z0-9._-]+$'
    reason_fallback: "invalid-reason"
    tls:                 # optional; see TLS rules below
      ca_cert: /etc/nauthd/ca.pem
      cert: /etc/nauthd/client.pem
      key: /etc/nauthd/client.key

  - name: static-block
    type: inline
    entries:
      - cidr: "203.0.113.0/24"
        reason: "static-cidr-block"
      - user_agent: "BadBot/1.0"
        reason: "static-ua-block"
```

**HTTP & retry rules:** only HTTP 200 is success; redirects are never followed (3xx
fails the source); Content-Type is ignored and body is parsed as JSON regardless. Retries
apply to transport errors, HTTP 5xx, and 429 with exponential backoff 200ms·2^n capped at
5s (no jitter; constants fixed, only `retries`/`timeout` configurable). `timeout` is per
attempt including connect, headers, and body read. Non-429 4xx, parse errors, and size
limit violations are not retried.

**TLS rules:** each `ca_cert`/`cert`/`key` optional; `cert` and `key` must appear
together; `ca_cert` alone is valid (custom CA for server verification, no client cert);
system roots used when `ca_cert` omitted; `tls:` with an `http://` URL is a config error;
minimum TLS 1.2. Plain HTTP or HTTPS with mTLS via these fields; no auth headers.

**Defaults:** `log.output: stderr`, `log.level: info`, `refresh.interval: 60s`,
`refresh.http.timeout: 10s`, `retries: 2`, `max_bytes: 8 MiB`,
`server.max_reject_reason_bytes: 2048`, `refresh.http.user_agent: identity.UserAgent()`.

**Config validation (strict):** unknown YAML keys rejected (KnownFields), unique source
names, ≥1 source required, `refresh.interval > 0`, positive timeouts/retries/max_bytes,
`max_reject_reason_bytes` at least 256 bytes (maximum valid Reason size), format enum, `type: http` requires `url` (http/https) and
`format`, `type: inline` requires `entries` and forbids `url`/`format`, cert/key pairing,
valid regexes, `reason_fallback` passes built-in validation + `reason_regex`. All static
validation runs in `--dry-run` without network activity. Fetch uses
`io.LimitReader(max_bytes+1)`; hitting the limit fails the source.

## 4. CLI (pflag, https://github.com/spf13/pflag)

```
nauthd [flags]

  -c, --config string       path to YAML config file (default "./config.yaml")
      --listen string       override server.listen from config
      --log-level string    zerolog level: debug|info|warn|error (default "info")
      --log-format string   json|console (default "json")
  -d, --dry-run             load and validate config, then exit (no server, no fetch)
  -t, --test-sources        fetch + parse all configured sources once via the same
                            pipeline (fallback/regex/size/retries), print per-source
                            counts (rules, skipped entries) and errors, exit nonzero
                            on any error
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
        proxy_buffer_size 8k;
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
- The installed nginx/1.30.8 accepts `http2 on;` + `proxy_http_version 2;` syntax.
- *Still verify `error_page` on the internal auth subrequest produces fail-open allow
  at runtime; adjust fallback form during implementation if needed.*

## 6. Architecture (DDD)

```
cmd/nauthd/main.go             # composition root: flags, config, wiring, signals
internal/
  domain/acl/                  # pure domain, no infra deps
    rule.go                    # Rule{Kind CIDR|UA, Prefix/UA, Reasons []string}
    reasons.go                 # built-in validation, regex fallback, dedup/sort/join cap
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
    aclsource/                 # source port impls: http fetcher (mTLS, retries), inline;
                               #   parsers simple + bandage-v0, size limit, reason_regex
    config/                    # YAML load + strict validation
  identity/                    # application identity (linker-injected vars, UserAgent)
```

- `domain/acl`: rule/prefix/UA matching, built-in reason validation/fallback/regex
  narrowing, reason-set union/dedup/sort/cap/join, trie index construction and lookup,
  `Decision` type. No imports outside stdlib.
- `app/authorize`: depends on a `RuleSetReader` interface (satisfied by `app/store`);
  no HTTP types.
- `app/refresh`: depends on a `Source` interface returning domain rules (or payload
  errors) plus skipped-entry warnings; builds new `RuleSet` indexes, `Store.Swap`.
  All-or-nothing; any failure keeps old. Background initial fetch; serialized ticker
  skipping missed ticks; always serve current ruleset.
- `infra/http`: `net/http` handler reads `Nauthd-Real-IP`/`Nauthd-User-Agent`, parses
  Real-IP strictly, calls `authorize`, writes 200 or 403 + `Nauthd-Reject-Reason`;
  wrapped with h2c handler; any method/path accepted.
- `infra/aclsource`: HTTP fetch with per-attempt context timeout, retries on
  transport/5xx/429 with backoff, `LimitReader`, only-200 success, no redirects,
  plain/mTLS client, configured `format`, `reason_regex` per source; parsers return
  rules with warnings for skipped entries and error if all entries of a non-empty
  source were skipped; inline source builds rules from `entries`.
- `infra/config`: YAML structs, defaults, strict validation (see §3).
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
- `GLOSSARY.md` (exists), `docs/adr/0001-*.md`, `docs/adr/0002-*.md`

## 8. Steps

- [ ] Add deps: `pflag`, `zerolog`, `yaml.v3`, `golang.org/x/net/http2` (h2c)
- [ ] `internal/identity` package (linker-injected vars, Summary/UserAgent accessors) and
      `Makefile` with ldflags, build/test/lint/run/dry-run/test-sources targets
- [ ] Domain rule types, built-in reason validation (printable ASCII no colon ≤256B),
      regex narrowing + fallback, dedup/sort/cap/join, IPv4/IPv6/IPv4-in-IPv6 prefix
      matching, exact UA matching
- [ ] CIDR bit-trie build/lookup with pre-computed per-node reason strings (plus
      whitelist trie, byte cap respected); exact UA map index
- [ ] `Store` with `atomic.Pointer` + race test
- [ ] Parsers: `simple` (findings + findings_ua, reasons[] with reasons_str fallback,
      payload vs entry errors, all-skipped guard), `bandage-v0` (version check, only
      `penalty.action == "reject"`, expiry ignored), per-source built-in validation +
      `reason_regex` + `reason_fallback`, size limits in HTTP fetcher
- [ ] Inline source with per-entry reasons; malformed inline entries fail config
      validation
- [ ] HTTP source: only 200 success, no redirects, per-attempt timeout, retries with
      backoff on transport/5xx/429, max_bytes, plain/mTLS, TLS ≥ 1.2
- [ ] Refresh loop: serialized ticker skipping missed ticks, all-or-nothing
      merge/build/swap, keep last-good on any error, background initial fetch,
      always-serve semantics
- [ ] `net/http` handler (+ h2c) + `authorize` use case (strict Real-IP parse/unmap,
      bad/missing header → allow, any method/path, statuses, capped Reject reason)
- [ ] Config loading/strict validation/defaults, pflag parsing with built-in help,
      zerolog setup (level + output dest), graceful shutdown
- [ ] CLI modes: `--dry-run` (validate config only, exit code), `--test-sources`
      (same pipeline once, per-source counts/errors, nonzero on error), `--version`
      (identity summary); default config `./config.yaml`
- [ ] Example config + nginx config with fail-open auth_request (HTTP/2; verify
      fail-open runtime behavior)
- [ ] Tests covering reason validation/fallback/merging/colon join/byte cap, trie
      overlap lookups, whitelist, parsers, payload vs entry errors, all-skipped guard,
      retries/redirect/status behavior, size limit, refresh failure/serialization,
      handler contract, atomic swap under `-race`, h2c request handling

## 9. Verification

- `go test ./...` and `go test -race ./...`
- Fixture parsers from small snapshots of the two report shapes (incl. UA findings,
  whitelist section ignored, bandage `drop`/`limit-bandwidth` ignored, `reject` kept,
  expiry ignored, invalid/missing reasons replaced by fallback, entries never dropped
  for reason issues, bad entries skipped with warning, all-skipped non-empty source
  fails)
- Reason tests: overlapping CIDRs within/across sources produce union, deduped, sorted
  colon-joined string; cap drops whole trailing reasons; UA exact matches; whitelist
  beats deny; bad/missing `Nauthd-Real-IP` → allow; IPv4-mapped IPv6 unmaps
- Handler test: sets `Nauthd-Real-IP`/`Nauthd-User-Agent`, asserts 200/403 and
  `Nauthd-Reject-Reason`; rejects ports/commas/zones/multi-value as allow; never reads
  socket IP or `User-Agent`; HTTP/2 (h2c) client test; any method/path accepted
- Refresh test with `httptest` sources: success swaps, any failure keeps old ruleset,
  oversize body fails without OOM, first load failure leaves empty allow-all ruleset,
  slow refresh skip ticks without overlapping, retries only on transport/5xx/429,
  redirects rejected
- Config tests: strict unknown keys, ≥1 source, TLS pair rules, http+tls rejected,
  fallback validation/regex, `reason_fallback` default = source name
- CLI tests: `--dry-run` accepts valid config / rejects invalid with nonzero exit;
  `--test-sources` passes against `httptest` sources and reports failures per source;
  `--version` prints identity summary
- Makefile check: `make build` injects identity via ldflags; binary `--version` and
  outbound User-Agent reflect injected values
- Manual: run nauthd with example config, nginx sample, curl allow/deny paths and check
  access log reason; stop nauthd and confirm nginx fail-open allows
