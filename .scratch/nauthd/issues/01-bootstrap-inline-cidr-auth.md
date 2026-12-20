# 01: Bootstrap nauthd: inline CIDR auth endpoint

**What to build:** A buildable, runnable daemon that answers nginx `auth_request` subrequests using inline CIDR Rules. It ships with a Makefile and linker-injected application identity, pflag CLI (`--config` default `./config.yaml`, `--listen`, `--log-level`, `--log-format`, `--version`, built-in help), zerolog logging to configured level/output, basic YAML config (`server`, `log`, inline Sources with CIDR entries), built-in Reason validation with `reason_regex`/`reason_fallback` (default Source name), CIDR Rule matching (IPv4, IPv6, IPv4-mapped IPv6 unmapped), and an h2c-capable `net/http` auth endpoint accepting any method/path. `Nauthd-Real-IP` is parsed strictly as a single literal IP after trimming; bad/missing headers allow immediately. Responses are `200` allow or `403` deny with `Nauthd-Reject-Reason` on deny only and no body. Termination signals trigger graceful shutdown.

**Blocked by:** None (can start immediately)

**Status:** done

- [x] `make build` produces a binary whose `--version` prints the injected identity summary and whose default HTTP User-Agent matches the identity User-Agent.
- [x] Running with an inline CIDR config allows unmatched clients and denies matching clients (IPv4, IPv6, and IPv4-mapped IPv6) with `403` and the expected `Nauthd-Reject-Reason` header; allowed responses have no reason header and no body.
- [x] Missing, malformed, or multi-value `Nauthd-Real-IP` (port, brackets, CIDR, comma list, zone) results in allow; any HTTP method and path are accepted with the body ignored.
- [x] Inline entry reasons are validated by built-in rules (printable ASCII, no colon/CR/LF/control/whitespace, ≤256 bytes) and by `reason_regex`; invalid or missing reasons are replaced by `reason_fallback` while the Rule still lives; invalid fallback fails config loading.
- [x] Malformed inline entries (unparseable CIDR or missing required fields) fail config validation; pflag's built-in help is shown; graceful shutdown drains in-flight requests on termination signals.
- [x] Behavior is tested through the assembled HTTP seam (httptest-style requests) and passes under `-race`; identity/Makefile behavior is verified.

## Comments

Implemented on integration branch `feat/nauthd` (commit `bd9370d`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
