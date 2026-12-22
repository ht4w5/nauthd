# 03: Admin listener over a Unix socket

**What to build:** An operator sets `admin.listen` to a Unix socket (plus optional `admin.socket_mode`, default `0660`) and scrapes `/metrics` and `/ruleset` through it, with the same lifecycle guarantees as the auth socket: stale-file recovery, live-listener refusal, deterministic mode after bind, and socket removal on graceful shutdown. A failed admin socket bind logs an error while the auth listener keeps serving Decisions, and a blank `admin.listen` still disables the listener entirely.

**Blocked by:** 02 (the listen lifecycle module and the Unix validation branch land with the auth listener).

**Status:** done

- [x] Strict config accepts `admin.listen: "unix:/abs/path"` with the same validation rules as the auth listener, plus optional `admin.socket_mode` (same octal rules, default `0660`), rejected when the admin listen address is TCP.
- [x] `GET /metrics` and `GET /ruleset` serve identically over the socket; other methods and unknown paths keep their existing `405`/`404` contract.
- [x] Stale recovery, live-refusal, mode-after-bind, and shutdown cleanup apply to the admin socket exactly as to the auth socket; both sockets are cleaned up by one graceful shutdown.
- [x] A failed admin socket bind (for example, a missing or unwritable parent directory) logs an error while the auth listener keeps serving Decisions.
- [x] The startup log shows the admin socket path and mode when enabled; blank `admin.listen` still disables the listener by default.
- [x] App seam tests cover scrape-through-socket, failed-bind-keeps-auth-serving, and cleanup of both sockets; strict-config tests cover the validation matrix; full suite, vet, and gofmt clean.

## Comments

Implemented on branch `unix/03-unix-socket-admin-listener` (commit `b3872ae`, merged into integration branch `feat/unix-socket-listener`). `admin.socket_mode` added to strict config (octal, default 0660, rejected with TCP listen); admin listener routed through `internal/infra/listen` with the identical lifecycle; seam tests cover /metrics and /ruleset over the socket, failed-bind-keeps-auth-serving, and one-shutdown-cleans-both. `go test ./...`, `go vet ./...`, `gofmt -l .` clean. Ticket closed.
