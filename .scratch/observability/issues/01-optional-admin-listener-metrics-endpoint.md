# 01: Optional admin diagnostics listener with Prometheus metrics endpoint

**What to build:** An operator can optionally enable a separate, private, unauthenticated admin listener via top-level `admin.listen`. When enabled it serves `GET /metrics` in Prometheus text format with metadata and standard Go/process metrics from a private metric set; other methods return `405` and unknown paths return `404`. Existing configs remain disabled by default, admin bind or serve failures log an error without stopping auth serving, and graceful shutdown covers both listeners.

**Blocked by:** None (can start immediately)

**Status:** done

- [x] Strict config accepts an optional top-level `admin` block with `listen`; omitted or blank disables the admin listener, a non-blank value is validated, unknown keys remain rejected, and existing configs behave unchanged.
- [x] When enabled, the admin listener is separate from the auth listener, has no application-level TLS or authentication, and serves only `GET /metrics` with `200` Prometheus text, `# HELP`/`# TYPE` metadata, and standard Go runtime/process metrics from a private metric set.
- [x] Other HTTP methods on `/metrics` return `405`; unknown paths on the admin listener return `404`.
- [x] A bind failure at startup or a serve error on the admin listener logs at `error` while the auth listener continues serving, and the existing auth response contract, HTTP/1.1, and unencrypted HTTP/2 behavior remain unchanged.
- [x] When active, the admin listener shuts down gracefully with the main server.
- [x] The example config documents the optional `admin.listen` block without enabling it unexpectedly, and example-config dry-run validation still succeeds.
- [x] Assembled application HTTP tests cover disabled default, enabled scrape, method/path responses, best-effort bind/serve failure, graceful shutdown, and concurrent safety; config tests cover decode/validation.

## Comments

Implemented on integration branch `feat/nauthd-observability` (commit `dfe2029`, merged in `8b4f043`). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `d16740b` (merged `d1dc988`). Ticket closed.
