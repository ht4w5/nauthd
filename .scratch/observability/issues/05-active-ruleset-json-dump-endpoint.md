# 05: Active Ruleset JSON dump endpoint

**What to build:** An operator can call `GET /ruleset` on the admin listener to inspect the canonical active Ruleset as deterministic JSON: merged CIDR and User-Agent Rules with sorted Reasons, normalized sorted Whitelist entries, and the reject reason byte cap. The immutable Ruleset retains a canonical merged-Rule view alongside its indexes without changing Decisions or additive reason-union semantics. Each response encodes one atomic snapshot directly.

**Blocked by:** 01 - Optional admin diagnostics listener with Prometheus metrics endpoint.

**Status:** done

- [x] `GET /ruleset` returns `200` with `Content-Type: application/json` and the exact shape `{"rules":[{"kind":"cidr"|"user_agent","target":"...","reasons":["..."]}],"whitelist":["..."],"max_reject_reason_bytes":N}`; other methods return `405` and unknown paths return `404`.
- [x] CIDR Rules are ordered by address then prefix length followed by User-Agent Rules sorted lexicographically; Reasons are sorted unique; Whitelist entries are normalized and sorted, making output deterministic.
- [x] The dump includes only canonical merged Rules, normalized Whitelist, and `max_reject_reason_bytes`; no per-Source provenance, raw pre-merge Rules, Refresh timestamps/generation, or config secrets appear, and no query filters or pagination are supported.
- [x] The domain Ruleset retains its canonical merged Rules without changing Decision matching, Whitelist precedence, additive reason union, or reject reason byte cap (ADR-0001).
- [x] Each request loads one atomic immutable snapshot and encodes it directly without a second full-response buffer copy; concurrent Refreshes yield a wholly old or wholly new Ruleset.
- [x] The dump reflects the initial inline Ruleset before the first HTTP Refresh completes and the last-good Ruleset after a failed Refresh; raw deny targets and Reasons remain confined to the private admin listener.
- [x] Assembled application HTTP tests cover exact schema/order, initial and last-good snapshots, method/path behavior, concurrent Refresh consistency, and race safety.

## Comments

Implemented on integration branch `feat/nauthd-observability` (commit `71e81ef`, merged in `a5abc42`). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `d16740b` (merged `d1dc988`). Ticket closed.
