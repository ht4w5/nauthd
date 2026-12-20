# 02: User-Agent Rules, Whitelist, and additive Reject reason

**What to build:** Complete the core decision semantics for inline Rules. Support inline `user_agent` entries matched by exact, case-sensitive string equality (empty UA targets are invalid; a missing/empty `Nauthd-User-Agent` header is an empty string that matches no configured UA Rule while IP Rules still apply). A global CIDR Whitelist always allows before any deny Rule, even when a UA Rule would deny. Overlapping deny Rules — within one Source or across Sources — contribute a union of Reasons with no precedence ordering; the final Reject reason is deduplicated, sorted lexicographically, colon-joined, and bounded by `server.max_reject_reason_bytes` (default 2048), including whole sorted Reasons until adding the next would exceed the budget. Internally use pre-computed reason strings on an IP prefix trie (including the Whitelist) and an exact-match UA map, so per-request work is bounded and lock-free behind an immutable Ruleset snapshot.

**Blocked by:** 01 (Bootstrap nauthd: inline CIDR auth endpoint)

**Status:** done

- [x] A client in the Whitelist is allowed even when matching a CIDR or UA deny Rule.
- [x] Overlapping CIDR Rules (nested/duplicate, same or different inline Sources) and overlapping UA/CIDR Rules produce the deduplicated, lexicographically sorted, colon-delimited union of all matched Reasons.
- [x] A Reject reason exceeding the byte cap drops whole trailing Reasons in sorted order; at least the first Reason fits; the cap is configurable and validated positive.
- [x] UA Rules match only exact, case-sensitive values; missing/empty UA matches no UA Rule but IP Rules still apply; empty UA target is rejected as a malformed entry.
- [x] Decisions for overlapping and whitelisted Clients are verified through the assembled HTTP seam, including large/overlapping rule sets to show bounded lookup behavior.

## Comments

Implemented on integration branch `feat/nauthd` (commit `edf8631`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
