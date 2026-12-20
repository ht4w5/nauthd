Status: ready-for-agent

## Problem Statement

Operators protecting HTTP services behind nginx need to deny abusive clients based on client IP and User-Agent, using rules produced by several independent ACL sources with different wire formats. Today there is no daemon that can fetch those sources periodically, merge them into one consistent in-memory ruleset, and answer nginx `auth_request` subrequests with allow/deny plus a human-readable reason for access logs. Denied requests must be explainable in nginx logs without reloading nginx, and neither a failing ACL source nor an unavailable auth daemon should take the protected service offline.

## Solution

Build `nauthd`, a Go daemon that runs as an nginx `auth_request` upstream using HTTP/2-capable `net/http`. nginx explicitly supplies each request's Client identity through `Nauthd-Real-IP` and `Nauthd-User-Agent`; nauthd answers `200` (allow) or `403` (deny), setting `Nauthd-Reject-Reason` on denial to the colon-delimited union of all matched Reasons. Rules are fetched on a fixed interval from HTTP Sources (`simple` and `bandage-v0` formats) and inline config Sources, become Rules, merged into an immutable Ruleset with a global CIDR Whitelist, and swapped atomically; a failed Refresh leaves the last-good Ruleset in place, and nginx is configured to fall back to allow-all when nauthd is unreachable. The daemon ships with a strict YAML config, pflag CLI (including dry-run, source test, and version modes), zerolog logging, a Makefile that injects application identity, an example config, and an example nginx configuration with fail-open `auth_request`.

## User Stories

1. As an nginx operator, I want nginx to call nauthd as an `auth_request` subrequest for a `server` or `location`, so that protected backends only receive allowed requests.
2. As an nginx operator, I want an allowed request to receive HTTP `200`, so that nginx proceeds with proxying normally.
3. As an nginx operator, I want a denied request to receive HTTP `403`, so that nginx returns its standard forbidden response.
4. As an nginx operator, I want a denied response to carry `Nauthd-Reject-Reason`, so that I can record why a request was rejected in the nginx access log.
5. As an nginx operator, I want an allowed response to omit `Nauthd-Reject-Reason` and carry no response body, so that responses are minimal and unambiguous.
6. As an nginx operator, I want nginx to pass the client IP in `Nauthd-Real-IP` and the User-Agent in `Nauthd-User-Agent`, so that nauthd does not need to trust proxy headers or the socket peer.
7. As an nginx operator, I want nauthd to ignore the socket peer, `X-Forwarded-For`, and `X-Real-IP`, so that only the explicitly configured nginx value determines the Client identity.
8. As an nginx operator, I want any HTTP method and any path to be accepted for the auth subrequest and the body ignored, so that a single auth endpoint can be reused by arbitrary locations.
9. As a security-conscious operator, I want a missing, empty, or malformed `Nauthd-Real-IP` (port, brackets, CIDR, comma list, IPv6 zone, multi-value) to be treated as not-matched and allowed, so that bad header values fail open rather than crash or misclassify.
10. As an nginx operator, I want `Nauthd-Real-IP` parsed strictly as a single literal IP with IPv4-mapped IPv6 unmapped to IPv4, so that IPv4 CIDRs and the Whitelist match IPv4-mapped clients consistently.
11. As an nginx operator, I want a missing or empty `Nauthd-User-Agent` treated as an empty string that matches no configured User-Agent Rule, while IP Rules still apply, so that headerless clients are still subject to IP denies.
12. As an operator, I want User-Agent Rules to match by exact, case-sensitive string equality, so that matching semantics are predictable.
13. As an operator, I want a global Whitelist of CIDRs that always allows a request before any deny Rules are considered, so that trusted networks are never blocked by upstream mistakes.
14. As an operator, I want matching deny Reasons from overlapping Rules, within one Source or across Sources, to be merged as a set, so that the Reject reason reports every contributing Rule.
15. As an operator, I want the final Reject reason deduplicated, sorted lexicographically, and joined with colons, so that access-log output is deterministic.
16. As an operator, I want no per-Source precedence or metric ordering, so that all matching Rules contribute equally.
17. As an operator, I want the Reject reason bounded by a configurable byte cap (default 2048), including whole sorted Reasons until the next would exceed the budget, so that the response header cannot outgrow nginx's upstream header buffer and cause a fail-open upstream error.
18. As an operator, I want nginx's `proxy_buffer_size` in the example configuration sized with headroom for the reject reason header, so that deny responses are never misclassified as upstream errors.
19. As an operator, I want nauthd to fetch Rules from HTTP Sources, so that external ACL producers can publish denylists without touching nauthd config.
20. As an operator, I want a `simple` HTTP Source to consume `findings` (IP/CIDR targets), `findings_ua` (exact User-Agent targets), and Reasons from the `reasons` array with `reasons_str` split on colon as fallback, so that the existing report shape works directly.
21. As an operator, I want `findings_whitelisted` and unrelated fields such as metrics, tags, and timestamps in `simple` Sources ignored, so that upstream schema extensions do not affect nauthd.
22. As an operator, I want a `simple` payload missing one of `findings` or `findings_ua` to treat it as empty and a payload missing both to fail, so that partial-shape mistakes are caught.
23. As an operator, I want a `bandage-v0` HTTP Source to require `version: 0` and reject other or missing versions, so that incompatible future formats are not misread.
24. As an operator, I want only `bandage-v0` reports with `penalty.action == "reject"` to become Rules, ignoring `drop` and `limit-bandwidth`, so that only reject penalties are enforced by nauthd.
25. As an operator, I want `bandage-v0` report `target` (IP or CIDR) and `report.reason` used for the Rule, with timestamps, expiry, tracker, and sample fields ignored, so that rule extraction is simple and independent of time.
26. As an operator, I want inline Sources in config with per-entry Rules where each entry is exactly one of `cidr` or `user_agent` and has its own `reason`, so that static exceptions and blocks live alongside fetched Rules.
27. As an operator, I want a bad inline entry (unparseable CIDR or missing required fields) to fail config validation, so that typos are caught before serving.
28. As an operator, I want a single malformed upstream entry (missing/unparseable `target`, empty User-Agent target, wrong field type) to be skipped with a warning log rather than failing the payload, so that one bad producer record does not freeze all ACL updates.
29. As an operator, I want payload-level failures (non-200 response, transport failure after retries, size limit exceeded, invalid JSON, wrong top-level shape, missing/wrong `bandage-v0` version, `simple` missing both arrays) to fail the Source and abort the Refresh, so that corrupt responses never replace good rules.
30. As an operator, I want a Source that contains raw entries but has all of them skipped to fail the Refresh, so that a producer schema break cannot silently empty its rules.
31. As an operator, I want per-Source `max_bytes` (default 8 MiB) enforced during fetch, failing the Source if exceeded, so that a huge or malicious response cannot exhaust memory.
32. As an operator, I want only HTTP 200 to count as success and redirects not followed (3xx fails the Source), so that fetching behavior is explicit and cannot drift to another location.
33. As an operator, I want `Content-Type` ignored and the body parsed as JSON regardless, so that upstream content-type mistakes do not break rule loading.
34. As an operator, I want configurable `timeout` per attempt (covering connect, headers, body) and `retries` extra attempts (default timeout 10s, retries 2), with global defaults under `refresh.http` and per-Source overrides, so that slow sources can be tuned without code changes.
35. As an operator, I want retries only for transport errors, HTTP 5xx, and 429, with fixed exponential backoff (200ms × 2^n, capped 5s, no jitter), while non-429 4xx, parse errors, and size violations fail immediately, so that retries help transient failures without multiplying deterministic failures.
36. As an operator, I want plain HTTP and HTTPS Sources with optional `tls` settings (`ca_cert`, `cert`, `key`), so that private mTLS-protected ACL endpoints can be used.
37. As an operator, I want `ca_cert` alone allowed for custom-CA server verification, `cert` and `key` required together for client auth, system roots used when `ca_cert` is omitted, `tls` with an `http://` URL rejected, and TLS ≥ 1.2, so that TLS configuration is safe and unambiguous.
38. As an operator, I want built-in Reason validation (non-empty printable ASCII 0x21–0x7E, no colon, no whitespace or CR/LF/control, ≤256 bytes), so that the header value and colon delimiter are always safe.
39. As an operator, I want an optional per-Source `reason_regex` that narrows the built-in validation and a `reason_fallback` defaulting to the Source `name`, so that producer reason vocabularies can be constrained without dropping Rules.
40. As an operator, I want any missing, empty, invalid, or regex-failing Reason replaced by `reason_fallback` while the Rule still lives, so that rules are never discarded for reason problems.
41. As an operator, I want config validation to require `reason_fallback` (when present or defaulted) to pass built-in validation and `reason_regex`, so that fallback values cannot reintroduce unsafe headers.
42. As an operator, I want the Refresh to fetch, parse, and merge every Source into one immutable Ruleset and swap it atomically, so that every request is decided against a single coherent snapshot.
43. As an operator, I want any Source failure or transport error to abort the entire Refresh and keep the last-good Ruleset active, so that partial or corrupt ACL generations are never applied.
44. As an operator, I want the Refresh loop serialized with missed ticks skipped, so that a slow Refresh never overlaps or queues another.
45. As an operator, I want the first Refresh to run in the background at startup while nauthd serves the empty Ruleset (allow all), so that startup is not blocked on upstream availability.
46. As an operator, I want nauthd to always serve whatever Ruleset it currently has with no fail-closed mode, and I want the nginx example to fall back to allow-all when nauthd is unreachable, so that control-plane failures do not take the protected service offline.
47. As an operator, I want the nginx example to configure `http2 on` and `proxy_http_version 2`, and nauthd to serve HTTP/1.1 plus h2c (and HTTP/2 over TLS automatically if TLS is added), so that nginx-to-nauthd traffic can use HTTP/2 as required.
48. As an operator, I want a strict YAML config with defaults (`log.output` stderr, `log.level` info, `refresh.interval` 60s, timeouts/retries/max_bytes/reason byte cap as above, `refresh.http.user_agent` defaulting to the application identity User-Agent), rejecting unknown keys, requiring at least one Source, unique Source names, valid enums/URLs/regexes, positive intervals/limits, and type-specific required fields, so that mistakes fail fast at startup.
49. As an operator, I want `log.level` and `log.output` (stderr, stdout, or file path) with zerolog, so that logs can go where my service manager expects.
50. As an operator, I want CLI flags `-c/--config` (default `./config.yaml`), `--listen`, `--log-level`, `--log-format`, `-d/--dry-run`, `-t/--test-sources`, `--version`, and pflag's built-in help, so that operation and diagnostics are scriptable.
51. As an operator, I want `--dry-run` to load and validate config and exit without starting the server or performing any network fetch, so that config changes can be checked in CI or before restart.
52. As an operator, I want `--test-sources` to fetch and parse every configured Source once through the same pipeline (fallback, regex, size, retry, selection rules), print per-Source rule and skipped-entry counts plus errors, and exit nonzero on any error, so that I can diagnose upstreams before deploying.
53. As an operator, I want `--version` to print the application identity summary, so that I can confirm the deployed build/commit.
54. As an operator, I want a Makefile that builds with `-ldflags` injecting version, commit, build date, and dirty state into the identity package and provides build/test/test-race/lint/run/dry-run/test-sources/clean targets, so that builds are reproducible and observable.
55. As an operator, I want the default outbound HTTP User-Agent to be the identity User-Agent string, so that ACL producers can identify nauthd traffic.
56. As an operator, I want graceful shutdown on termination signals, so that in-flight requests are drained and the process exits cleanly.
57. As a developer, I want DDD layering (`domain` / `app` / `infra`) with domain logic free of infrastructure dependencies and readers lock-free behind an atomic pointer swap, so that matching/merge semantics stay testable and the request path stays fast and race-free.
58. As a developer, I want an IP prefix trie with pre-computed reason strings for CIDR matching (including the Whitelist) and an exact-match map for User-Agents, so that lookups are bounded and per-request work is minimal.

## Implementation Decisions

- **DDD modules**:
  - `domain/acl`: Rule (CIDR or exact User-Agent target plus Reasons), Reason validation/fallback/regex narrowing, reason-set union/dedup/sort/byte-cap/join, CIDR prefix trie for deny and Whitelist (pre-computed per-node reason strings), exact User-Agent map, immutable Ruleset with `Match(ip, ua) Decision`. Stdlib only.
  - `app/authorize`: `Decide(ip, ua) -> Decision` depending on a Ruleset reader interface.
  - `app/refresh`: fetch all Sources, parse, merge, build Ruleset, swap; serialized ticker skipping missed ticks; background initial Refresh; all-or-nothing errors keep old Ruleset.
  - `app/store`: `atomic.Pointer[Ruleset]`; zero locks on request path.
  - `infra/http`: `net/http` handler with h2c support; strict header parsing; response contract.
  - `infra/aclsource`: HTTP fetcher (per-attempt timeout, retry/backoff on transport/5xx/429, no redirects, only 200 success, size limit, plain/mTLS), inline Source, `simple` and `bandage-v0` parsers, reason validation/regex/fallback, per-entry warning skip and all-skipped guard.
  - `infra/config`: strict YAML loading, defaults, validation.
  - `identity`: linker-injected application identity values and accessors (`Summary`, `UserAgent`, etc.) following the documented pattern.
- **HTTP contract**: request headers `Nauthd-Real-IP`, `Nauthd-User-Agent`; response `200` allow, `403` deny; header `Nauthd-Reject-Reason` on deny only; no body; any method/path accepted. Client IP parsed as a single literal IP via `net/netip` after trimming whitespace, IPv4-mapped IPv6 unmapped; bad/missing IP allows immediately; missing/empty UA is empty string.
- **Matching and merge**: denylist + global CIDR Whitelist (whitelist wins over all deny Rules); every matching deny Rule contributes its Reasons; final Reject reason is deduped, sorted, colon-joined, including whole Reasons within `server.max_reject_reason_bytes` (default 2048). No precedence ordering. Recorded in ADR-0001.
- **Refresh semantics**: all-or-nothing atomic swap, last-good serving, background initial fetch, serialized loop with skipped ticks, always serve (empty ruleset = allow). Recorded in ADR-0002.
- **Wire formats**:
  - `simple`: `findings[]` (IP/CIDR `target` + `reasons[]`, `reasons_str` split on `:` fallback), `findings_ua[]` (exact non-empty UA `target` + reasons), ignore `findings_whitelisted` and other fields; missing one array = empty, both missing = failure.
  - `bandage-v0`: require `version: 0`; only `reports[]` with `penalty.action == "reject"`; `target` IP/CIDR; reason from `report.reason`; ignore `drop`/`limit-bandwidth` and expiry/timestamps/tracker/sample.
  - `inline`: `entries[]` each with exactly one of `cidr` or `user_agent` plus `reason`.
- **Errors boundary**: payload/HTTP/size/JSON/version/top-level errors fail the Refresh; per-entry malformed entries are skipped with a warning; a non-empty Source whose entries are all skipped fails the Refresh; empty UA targets invalid.
- **Reason rules**: built-in validation always applies (printable ASCII 0x21–0x7E, no `:`, no CR/LF/control/whitespace, ≤256 bytes); `reason_regex` narrows; `reason_fallback` defaults to Source `name` and must satisfy built-in validation and `reason_regex`; invalid/missing upstream Reasons are replaced, never dropping the Rule.
- **HTTP fetch policy**: only 200 succeeds; redirects not followed; Content-Type ignored; `timeout` per attempt including body; `retries` = extra attempts; exponential backoff 200ms × 2^n capped 5s, no jitter; non-429 4xx/parse/size failures not retried; `io.LimitReader(max_bytes+1)` enforcement.
- **TLS policy**: optional `tls` with `ca_cert`, `cert`, `key`; `cert`+`key` paired; `ca_cert` alone valid; system roots if no `ca_cert`; TLS ≥ 1.2; `http://` + `tls` rejected.
- **Config schema** (contract): top-level `server` (`listen`, `max_reject_reason_bytes`), `log` (`level`, `output`), `refresh` (`interval`, `http` with `timeout`, `retries`, `max_bytes`, `user_agent`), `whitelist` (`cidrs`), `sources` (list with `name`, `type`, optional `format`, `url`, `max_bytes`, `timeout`, `retries`, `reason_regex`, `reason_fallback`, `tls`, and inline `entries`). Strict decoding rejects unknown keys; ≥1 Source required; validation rules per §User Stories 48.
- **CLI**: pflag with built-in help; flags `-c/--config` (default `./config.yaml`), `--listen`, `--log-level`, `--log-format`, `-d/--dry-run`, `-t/--test-sources`, `--version`; dry-run validates only; test-sources runs the full fetch/parse pipeline once and reports per-Source counts/errors; version prints identity summary.
- **Identity/Makefile**: identity package with linker-injected `name`, `version`, `commit`, `buildDate`, `dirtyFlag` and derived accessors; Makefile `-ldflags` injection and targets `build`, `test`, `test-race`, `lint`, `run`, `dry-run`, `test-sources`, `clean`.
- **Nginx example**: `/etc/nginx`-style snippet with `upstream nauthd`, internal auth location using `proxy_pass`, `proxy_http_version 2`, `proxy_pass_request_body off`, empty `Content-Length`, `Nauthd-Real-IP`/`Nauthd-User-Agent` headers, short connect/read timeouts, `proxy_buffer_size 8k`, `proxy_intercept_errors on` + `error_page` allowing on 500/502/503/504, `log_format` capturing the reject reason, and `auth_request` usage in a protected location. Runtime behavior of fail-open `error_page` must be verified during implementation.
- **Logging**: zerolog configured by `log.level` and `log.output` (stderr/stdout/file path).
- **Shutdown**: graceful server shutdown on termination signals.

## Testing Decisions

- **Good tests** assert observable behavior at a public seam, not internal structure: HTTP request/response status and headers for decisions, observable ruleset changes after a Refresh, CLI exit codes/output, and config accept/reject behavior. Reason order/joining is observable through the response header.
- **Primary seam — nauthd HTTP auth interface (assembled service)**: drive the real handler + authorize + store + refresh + domain stack via `net/http` requests, with ACL HTTP Sources served by `httptest` servers and an in-memory config. This single seam covers allow/deny, header parsing (strict IP, IPv4-mapped unmapping, missing/bad/IPv4/IPv6, missing UA, case-sensitive UA), Whitelist precedence, overlapping CIDR/UA reason union/dedup/sort/colon-joining, byte cap dropping trailing reasons, inline + simple + bandage-v0 parsing, reason validation/fallback/regex, malformed-entry skipping, all-skipped-source failure, size limits, HTTP status/redirect/retry behavior, TLS/mTLS source config (httptest TLS), refresh all-or-nothing last-good preservation, initial empty-ruleset allow, serialized refresh with missed ticks, and h2c handling. Refresh timing is driven with short intervals and polling decisions until convergence; failures are injected through `httptest` handlers (non-200, abrupt close, oversized body, malformed JSON).
- **CLI seam — process invocation**: test `--dry-run` (valid config exits 0 without network; invalid config such as `reason_regex` without usable fallback exits nonzero), `--test-sources` (success counts and nonzero failures against test sources), `--version` (identity summary), default config path behavior, and pflag help. Binary built via Makefile confirms injected identity values propagate to `--version` and outbound User-Agent.
- **Race/atomic swap**: run the HTTP seam tests under `go test -race` with concurrent requests while refreshes swap Rulesets, asserting no data races and only coherent old-or-new decisions.
- **No existing test prior art**: repository is greenfield; establish standard Go table-driven behavior tests and httptest-based integration tests at the seams above. Avoid unit-testing parser/trie internals separately; exercise them through the assembled HTTP seam with fixtures derived from the two report shapes.
- **Manual check**: run nauthd with the example config and nginx example, curl allow/deny paths, verify reject reason appears in access log, stop nauthd and confirm nginx fail-open allows.

## Out of Scope

- Hot reloading config or sources on file change.
- Metrics endpoint, health/readiness endpoints.
- Auth headers for private upstreams (only plain HTTP or mTLS is supported).
- Local file, S3, or other non-HTTP Source transports.
- Prefix, substring, glob, or regex User-Agent matching (exact equality only).
- Persistence/caching of fetched Rules across restarts.
- Per-Source precedence/metric ordering or partial refreshes.
- Enforcing non-`reject` bandage penalties (`drop`, `limit-bandwidth`) or honoring `bandage-v0` expiry.
- Automatic nginx configuration generation (example config is provided only).
- Documenting the bandage reject-only behavior as an ADR (recorded here as intended behavior).
- Configurable retry backoff constants (only `timeout` and `retries` are configurable).

## Further Notes

- Design artifacts: `PLAN.md` (approved plan), `GLOSSARY.md` (canonical vocabulary: Client identity, Source, Rule, Reason, Ruleset, Whitelist, Decision, Reject reason, Refresh), `docs/adr/0001-additive-reason-union.md`, `docs/adr/0002-atomic-refresh-fail-open.md`.
- Use glossary terms consistently in code, issues, and tests; avoid listed synonyms.
- Installed `nginx/1.30.8` accepts the example `http2 on;` + `proxy_http_version 2;` syntax; fail-open `error_page` runtime behavior still needs verification during implementation.
- Module was initialized with Go 1.27.4; planned dependencies are `pflag`, `zerolog`, `yaml.v3`, and `golang.org/x/net/http2` (h2c).
- No code has been implemented yet; repository currently contains only docs and `go.mod`.
