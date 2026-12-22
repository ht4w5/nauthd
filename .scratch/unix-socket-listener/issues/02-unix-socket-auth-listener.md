# 02: Auth Decisions over a Unix socket (tracer bullet)

**What to build:** An operator sets `server.listen: "unix:/run/nauthd/nauthd.sock"` (plus optional `server.socket_mode`, default `0660`) and nauthd serves the nginx auth contract over that socket: `200` allow, `403` deny with one Reject reason header, no body, identical Decision outcomes for the same Client identity headers, HTTP/1.1 plus unencrypted HTTP/2 server behavior unchanged. The daemon owns the socket lifecycle: a leftover stale file is unlinked and rebound, a live listener on the path refuses startup with a clear error, permissions are applied explicitly after bind so the mode is deterministic regardless of umask, and graceful shutdown removes the socket file — but only if its inode is still the one this instance bound. `--listen` accepts the Unix form, and the startup log summary shows the socket path and mode. Demoable: one config plus a request through the socket returns allow/deny.

**Blocked by:** 01 (the shared listen validator gains the Unix branch on top of the shared TCP validation).

**Status:** done

- [x] Strict config accepts `server.listen: "unix:/abs/path"`: absolute path required, no whitespace, over-length paths rejected at validation with a clear message; TCP forms continue to validate unchanged.
- [x] `server.socket_mode` is optional octal (three or four digits, at most `0777`, default `0660`); it is rejected when the listen address is TCP, and invalid octal is rejected.
- [x] With a Unix listen, the daemon serves allow and deny Decisions over the socket with responses identical to TCP for the same headers (seam tests over the socket: allow `200`, deny `403` with exactly one Reject reason value, empty body).
- [x] The socket file exists after startup with the configured mode (default `0660`), applied explicitly after bind.
- [x] A leftover dead socket file, and a non-socket file at the path, are each unlinked and rebound; when a live listener answers on the path, startup fails with a clear error and does not steal the socket.
- [x] Graceful shutdown removes the socket file; a replacement instance's socket (different inode) is not removed by the old instance's shutdown.
- [x] The `--listen` flag override accepts the Unix form, and the startup log summary includes the socket path and mode when listening on a socket.
- [x] Config validation tests plus app seam tests over the socket cover the above; full test suite, vet, and gofmt clean.

## Comments

Implemented on branch `unix/02-unix-socket-auth-listener` (commit `67ecb42`, fast-forwarded into integration branch `feat/unix-socket-listener`). New `internal/infra/listen` lifecycle module (probe-and-refuse, unlink, bind, chmod-after-bind, inode-checked Close cleanup) wired to the auth listener; `unix:` validation and `server.socket_mode` in strict config; `--listen` accepts the Unix form; seam tests cover Decisions over the socket, mode, stale/live lifecycle, shutdown cleanup, replacement-inode preservation, and startup log fields. `go test ./...`, `go vet ./...`, `gofmt -l .`, `go test -race ./internal/app ./internal/infra/config` clean. Ticket closed.
