# Unix socket support for the nauthd server listener

## Context

nauthd currently binds its auth listener and admin listener as TCP only
(`net.Listen("tcp", ...)` in `internal/app/app.go`). The intended production
deployment fronts nauthd with nginx via `auth_request`, with nginx and nauthd
running as two separate Docker containers on the same host. A Unix domain
socket avoids the TCP loopback stack, removes port allocation concerns, and
lets access to the daemon be controlled by filesystem permissions on a volume
shared by the two containers. The existing h2c setup (`proxy_http_version 2;`
in `deploy/nauthd_auth.conf`) works identically over a Unix socket — only the
`upstream nauthd` line changes to `server unix:/run/nauthd/nauthd.sock;`.

Decisions (confirmed with user):

- Address syntax: `unix:/abs/path` prefix on the existing `server.listen` /
  `admin.listen` fields (mirrors nginx upstream syntax); TCP stays `host:port`.
  `--listen` flag override works unchanged.
- Socket permissions: new optional `server.socket_mode` / `admin.socket_mode`
  (octal string, default `0660`), applied via `chmod` after bind. For
  cross-container deployments where UIDs/GIDs don't line up, the docs show the
  `socket_mode: 0666` + root-owned shared-volume recipe (Postgres-style).
- Both `server.listen` and `admin.listen` accept Unix sockets.
- Stale-socket policy: probe before bind (dial with ~250ms timeout). Live
  listener → refuse to start; connection refused → unlink stale file and bind.
- Root is not required for e2e, so `scripts/verify-nginx-e2e.sh` gains a
  Unix-socket pass.

Non-goals: abstract (`@name`) sockets, systemd socket activation, creating
parent directories (the shared volume / `RuntimeDirectory` must exist).

## Approach

1. **Listen address parsing + validation** (`internal/infra/config`):
   - Add `parseListenAddr(raw)` → `(network, addr string, isUnix bool, err)`:
     `unix:`-prefixed → require absolute path, no whitespace, ≤ 107 bytes
     (Linux `sun_path` limit; reject early with a clear message instead of a
     cryptic bind error); otherwise → existing TCP form (reuse the
     `validateAdminListen` / `validListenHostname` logic, generalized and
     shared).
   - New `ServerConfig.SocketMode` / `AdminConfig.SocketMode` (`yaml:
     "socket_mode"`), parsed as octal (3–4 digits, ≤ 0777). Strictly reject
     `socket_mode` when the section's listen is TCP.
   - Behavior change to flag in review: `server.listen` previously had no
     format validation (only non-empty); it now validates like `admin.listen`.
     Garbage that used to fail at bind time now fails at config load with a
     clearer message.
   - Note: the `--listen` override is applied after `config.Load` (validation
     already ran), same as today; override errors still surface at bind time
     via the listen helper.

2. **Listener lifecycle** (new package `internal/infra/listen`):
   - `New(rawAddr string, mode os.FileMode) (net.Listener, error)` — TCP
     passthrough to `net.Listen("tcp", ...)`; Unix path:
     a. If the file exists: `net.DialTimeout("unix", path, 250ms)`. Connects
        → error "live listener at <path>" (refuse; conservative on timeout).
        Refused → `os.Remove(path)` (handles stale files and dead symlinks).
     b. `net.Listen("unix", path)`; `os.Chmod(path, mode)` for deterministic
        permissions regardless of umask.
     c. Wrap the listener so `Close()` removes the socket file **only if its
        inode still matches the one we bound** (~10 lines; prevents a shutdown
        race where a replacement instance's socket is deleted).
   - `app.Run` uses this for both listeners; adds `socket_mode` to the startup
     log line when listening on a Unix socket (`ln.Addr().String()` already
     prints the path). Graceful shutdown in `serve`/`serveAdmin` then cleans
     up the file via the wrapper's `Close`.

## Files to modify

- `internal/infra/listen/listen.go` + `listen_test.go` — new package.
- `internal/infra/config/config.go` — listen parsing/validation, `socket_mode`
  fields, defaults (`0660`).
- `internal/infra/config/config_test.go` — validation cases.
- `internal/app/app.go` — replace both `net.Listen("tcp", ...)` calls; startup
  log field.
- `internal/app/seam_test.go` — app-level Unix-socket run: allow/deny through
  the socket, stale-socket refusal, socket removed on shutdown.
- `cmd/nauthd/main.go` — `--listen` help text: "host:port or unix:/path".
- `config.example.yaml` — commented `unix:` example + `socket_mode`.
- `deploy/nauthd.conf` — commented `server unix:/run/nauthd/nauthd.sock;`
  alternative with shared-volume note.
- `docs/nginx-example.md` — Unix socket transport section incl. the
  two-container recipe (shared volume for the socket dir; either matching
  `user:`/GID with default `0660`, or `socket_mode: 0666` with a root-owned
  volume) + runtime findings from the e2e run.
- `scripts/verify-nginx-e2e.sh` — second pass with nauthd on
  `unix:$TMP/nauthd/nauthd.sock`, nginx upstream sed'd to
  `server unix:...;`, `wait_socket` helper, full allow/deny/fail-open suite
  over the socket; still fully non-root.
- `docs/adr/0003-unix-socket-listener.md` — record probe-and-refuse
  stale-socket policy, chmod-after-bind, inode-checked cleanup, and the
  container permission tradeoff (repo ADR prose style).

## Reuse

- `validateAdminListen` / `validListenHostname` (`internal/infra/config/config.go`)
  — generalize for both sections and both address families.
- `serve` / `serveAdmin` (`internal/app/app.go`) — unchanged; they take a
  `net.Listener`, so the Unix wrapper drops in, and their `Shutdown` path
  triggers the wrapper's cleanup.
- `deploy/nauthd_auth.conf` — unchanged (h2c over Unix works).

## Steps

- [ ] 1. Config: add `socket_mode` fields + shared listen-address validation
      (`unix:` and TCP forms) with unit tests.
- [ ] 2. `internal/infra/listen` package: TCP passthrough + Unix lifecycle
      (probe, unlink, bind, chmod, inode-checked close cleanup) with unit
      tests.
- [ ] 3. Wire into `app.Run` (server + admin listeners, startup log); update
      `--listen` help text.
- [ ] 4. App seam tests over a Unix socket (serve, decide via socket,
      graceful-shutdown cleanup, second-instance refusal).
- [ ] 5. Deploy/docs: `config.example.yaml`, `deploy/nauthd.conf`,
      `docs/nginx-example.md` (incl. two-container recipe),
      ADR 0003.
- [ ] 6. Extend `scripts/verify-nginx-e2e.sh` with the Unix-socket pass.

## Verification

- `go test ./...`, `go vet ./...`, `gofmt -l .` (Makefile `lint`).
- `nauthd --config <unix-config> --dry-run` validates.
- `scripts/verify-nginx-e2e.sh` — both passes (TCP + Unix) green on
  nginx/1.30.8: allow, deny by UA, deny by CIDR, fail-open after killing
  nauthd; capture findings into `docs/nginx-example.md`.
- Manual lifecycle checks: start twice → second refuses while first is live;
  kill -TERM → socket file gone; stale socket file → next start unlinks and
  binds.
- Manual two-container check (if Docker available): shared volume, nginx
  worker connects with `socket_mode: 0666`.
