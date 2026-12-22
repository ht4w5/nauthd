# 01: Shared strict validation for all listen addresses (prefactor)

**What to build:** An operator who writes a malformed `server.listen` TCP address (bad host, non-numeric or out-of-range port, embedded whitespace) gets a clear validation error at config load naming the field, exactly as `admin.listen` already does. One shared validator enforces the same strict `host:port` rules for both sections; every existing valid config (including `127.0.0.1:0` forms) continues to decode and pass `--dry-run` unchanged. This generalization is the seam the Unix address form lands on in the next ticket.

**Blocked by:** None (can start immediately).

**Status:** done

- [x] `server.listen` is validated with the same strict `host:port` rules as `admin.listen`: IP or valid hostname, numeric port 0–65535, no whitespace; invalid values fail at load with a clear error naming `server.listen`.
- [x] Blank `server.listen` still fails as today; previously valid configs (loopback-zero, wildcard, hostname forms) decode unchanged.
- [x] Strict-config table tests cover the new server-side validation cases (bad host, non-numeric port, out-of-range port, whitespace, valid hostname accepted) alongside the existing admin cases.
- [x] `--dry-run` with a malformed `server.listen` exits nonzero with the validation message without attempting to bind.
- [x] Full test suite, vet, and gofmt clean.

## Comments

Implemented on branch `unix/01-shared-listen-validation` (commit `83981df`, fast-forwarded into integration branch `feat/unix-socket-listener`). Shared `validateListenAddr` now backs both `server.listen` and `admin.listen` TCP validation; strict-config tables and a CLI `--dry-run` test cover the new cases. `go test ./...`, `go vet ./...`, `gofmt -l .` clean. Ticket closed.
