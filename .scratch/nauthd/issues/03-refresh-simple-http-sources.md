# 03: Refresh from `simple` HTTP Sources

**What to build:** Fetched Rules update decisions without restarting the daemon. Config gains `refresh.interval`, `refresh.http` defaults (`timeout`, `retries`, `max_bytes`, `user_agent` defaulting to the identity User-Agent), and HTTP Sources (`type: http`, `format: simple`, `url`, per-Source overrides) alongside inline Sources. Parse `simple` payloads: `findings` (IP/CIDR targets), `findings_ua` (exact non-empty UA targets), Reasons from `reasons` with `reasons_str` split on colon as fallback; ignore `findings_whitelisted` and all other fields; missing one of the two arrays is empty, missing both fails the payload. Fetch accepts only HTTP 200 (redirects never followed, Content-Type ignored), uses a per-attempt timeout covering connect/headers/body, and enforces `max_bytes` via a bounded reader. Payload-level failures fail the Source and abort the Refresh; malformed individual entries are skipped with a warning; a non-empty Source whose entries are all skipped fails the Refresh. The Refresh loop serializes work, skips missed ticks, runs the first fetch in the background at startup while serving the empty allow-all Ruleset, builds a new immutable Ruleset, and swaps atomically only on complete success; any failure keeps the last-good Ruleset active and is logged.

**Blocked by:** 02 (User-Agent Rules, Whitelist, and additive Reject reason)

**Status:** done

- [x] Running with an HTTP `simple` Source allows/denies according to the fetched `findings` and `findings_ua` Rules after the initial background Refresh, with identity-default outbound User-Agent observable at the Source.
- [x] `reasons` Reasons are applied; when `reasons` is absent, `reasons_str` is split on colon; `findings_whitelisted` and unrelated fields are ignored; reasons still undergo built-in validation/regex/fallback.
- [x] Only 200 succeeds; 3xx is never followed and fails the Source; non-JSON or wrong top-level shape fails; oversized body fails without excessive memory use; per-attempt timeout applies.
- [x] Malformed entries are skipped with a warning; an all-skipped non-empty Source fails the Refresh; missing one array is treated as empty while missing both fails.
- [x] A failing Refresh leaves the previous Ruleset serving unchanged; a successful Refresh swaps in the merged multi-Source Ruleset (union of Reasons across Sources); initial fetch failure leaves the empty allow-all Ruleset; a Refresh still running at the next tick prevents overlap (missed tick skipped).
- [x] The Refresh lifecycle (background initial fetch, swap, last-good retention, serialization) is verified through the assembled HTTP seam with `httptest` Sources and passes under `-race` with concurrent requests.

## Comments

Implemented on integration branch `feat/nauthd` (commit `09d65f4`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
