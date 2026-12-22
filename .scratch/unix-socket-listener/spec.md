Status: ready-for-agent

## Problem Statement

Operators deploy nauthd as one of two Docker containers on a host, with nginx in the other container fronting it via `auth_request`. Today the only available transport between the two is a TCP loopback listener: the operator must allocate a port, and access to the daemon is controlled by network reachability rather than by the filesystem. A Unix domain socket would drop the TCP loopback stack entirely, make access a matter of file permissions on a directory shared by the two containers, and match the address style nginx itself uses for local upstreams. The daemon currently cannot bind its auth listener (or the optional admin diagnostics listener) to a Unix socket at all: listen addresses are hardwired to TCP, and a leftover socket file from a crashed instance would block startup with a cryptic "address already in use" until manually removed.

## Solution

nauthd's `server.listen` and `admin.listen` configuration accept a Unix socket address in addition to the existing TCP form: a `unix:`-prefixed absolute path, mirroring nginx's own upstream address syntax (for example `unix:/run/nauthd/nauthd.sock`). An optional per-section `socket_mode` (octal, default `0660`) makes the socket accessible to the nginx worker user, with a documented `0666`-plus-root-owned-volume recipe for cross-container UID/GID setups. The daemon owns the socket lifecycle: a leftover dead socket file is unlinked and rebound automatically, a live listener on the same path refuses a second start with a clear error, the file's permissions are set deterministically after bind regardless of umask, and graceful shutdown removes the socket file — but only if it is still the exact one that instance bound. The nginx contract is untouched: `200`/`403` Decisions, the Reject reason header, unencrypted HTTP/2 (h2c), and the fail-open deployment story all behave identically over the socket, so switching the upstream to `server unix:/run/nauthd/nauthd.sock;` is a one-line nginx change. Deploy snippets, the example config, the nginx example doc (including the two-container recipe), an ADR, and the end-to-end nginx verification script are updated to match.

## User Stories

1. As an operator, I want to point `server.listen` at a Unix socket path, so that nginx on the same host reaches nauthd without the TCP loopback stack.
2. As an operator, I want the Unix address form to be `unix:/abs/path`, mirroring nginx's own upstream syntax, so that nauthd and nginx configs read consistently.
3. As an existing operator, I want TCP `host:port` listen addresses to keep working unchanged, so that upgrading adds the feature with no migration.
4. As an operator, I want the `--listen` flag override to accept the Unix form as well, so that I can switch transports without editing the config file.
5. As an operator, I want a configurable `server.socket_mode` (default `0660`), so that the nginx worker user gains access via a shared group while others are excluded.
6. As an operator deploying nginx and nauthd as separate containers with different UIDs/GIDs, I want to set `socket_mode: 0666` on a root-owned shared volume, so that cross-container identity mismatch does not block connections.
7. As an operator, I want the socket's permissions applied explicitly after bind, so that any container umask still yields the mode I configured.
8. As an operator, I want a leftover socket file from a crashed instance to be unlinked and rebound automatically, so that restarts never need manual cleanup.
9. As an operator, I want startup to refuse to bind when a live listener answers on the existing socket, so that two instances can never silently compete for one path.
10. As an operator, I want the probe that distinguishes live from stale to connect and see an answer as "live", so that a stopped-but-alive instance is never had its socket stolen.
11. As an operator, I want graceful shutdown to remove the socket file, so that clean restarts leave nothing stale behind.
12. As an operator, I want shutdown cleanup to remove only the socket file whose inode this instance bound, so that a replacement instance's socket survives a restart race.
13. As an operator, I want invalid Unix forms (relative paths, embedded whitespace, over-length paths) rejected during config validation, so that mistakes fail before serving.
14. As an operator, I want Unix paths longer than the OS sockaddr limit rejected at validation with a clear message, so that I never see a cryptic bind error.
15. As an operator, I want `socket_mode` rejected when the section's listen address is TCP, so that strict config never accepts dead settings.
16. As an operator, I want `socket_mode` parsed as octal with a strict shape (three or four digits, at most `0777`), so that `0660` never silently means decimal six-hundred-sixty.
17. As an operator, I want the startup log summary to show the Unix socket path and its mode, so that the effective transport is visible in logs.
18. As an operator, I want `admin.listen` to accept a Unix socket address too, so that metrics and the ruleset dump can be exposed without any TCP port.
19. As an operator, I want a separate optional `admin.socket_mode`, so that diagnostics access can be more restrictive than the auth path.
20. As an operator, I want admin listener failure semantics unchanged with a Unix socket (error logged, auth listener keeps serving), so that enabling a diagnostics socket never threatens availability.
21. As an operator, I want the admin listener to shut down gracefully and clean up its socket file together with the auth listener, so that restarts remain clean for both.
22. As an operator, I want Decisions served over the socket to be byte-identical to TCP (`200` allow, `403` deny, one Reject reason header on deny, no body), so that the nginx contract does not change with the transport.
23. As an operator, I want unencrypted HTTP/2 (h2c) to keep working over the socket, so that nginx's `proxy_http_version 2;` setup works unchanged.
24. As an operator, I want Client identity parsing and Ruleset evaluation to behave identically over the socket, so that Decision outcomes match the TCP deployment for the same headers.
25. As the nginx frontend, I want to reach nauthd via `upstream nauthd { server unix:/run/nauthd/nauthd.sock; }`, so that the auth subrequest never touches the network stack.
26. As the nginx frontend, I want upstream keepalive connections to work over the Unix socket, so that subrequest latency stays low without per-request connection setup.
27. As the nginx frontend, I want the fail-open behavior (`502` from a dead socket redirected to an allow response) to work unchanged, so that a nauthd outage never takes the protected service offline.
28. As a security-conscious operator, I want access to the daemon governed by filesystem permissions on a root-owned directory, so that the auth path is unreachable from other hosts or network namespaces.
29. As an operator deploying containers, I want the docs to spell out the shared-volume recipe (a volume mounted into both containers carrying the socket directory), so that the two-container setup is copy-paste.
30. As an operator deploying containers, I want the docs to explain when to use matching `user:`/GID with the default `0660` versus `0666` on a root-owned volume, so that I can pick the permission recipe that fits.
31. As an operator, I want `--dry-run` to validate a Unix socket config without binding, so that I can check configuration before deploying.
32. As an operator, I want `--test-sources` to work unchanged with a socket config, so that Source checks are transport-independent.
33. As a developer, I want the socket lifecycle (probe, unlink, bind, chmod, inode-checked cleanup) in one reusable infra module, so that the auth and admin listeners share identical semantics.
34. As a developer, I want `server.listen` TCP forms validated with the same strictness `admin.listen` already has, so that config mistakes surface at load time with clear errors.
35. As a maintainer, I want the example config to document the Unix listen form and `socket_mode`, so that the feature is discoverable and copyable.
36. As a maintainer, I want the reusable nginx deploy snippet to show the `server unix:...` upstream alternative with a note about h2c still working, so that switching transports is a one-line change.
37. As a maintainer, I want an ADR recording the stale-socket policy, chmod-after-bind, inode-checked cleanup, and the container permission tradeoff, so that those decisions outlive the implementation.
38. As a maintainer, I want the nginx end-to-end verification script to run the full allow/deny/fail-open suite over the socket as well as TCP, so that regressions in the socket transport are caught automatically.
39. As a maintainer, I want the socket e2e pass to run entirely as a non-root user in a temporary directory, so that no CI environment needs privileges for it.
40. As a Prometheus scraper, I want to scrape `/metrics` through the admin Unix socket, so that diagnostics reach me without the daemon opening any TCP port.

## Implementation Decisions

- **Address syntax**: listen addresses are discriminated strings. TCP keeps the existing `host:port` form; Unix sockets use a `unix:` prefix followed by an absolute path (for example `unix:/run/nauthd/nauthd.sock`). No separate socket field, no new listener concept, and the `--listen` CLI override works unchanged.
- **Config schema**: new optional `socket_mode` under both the `server` and `admin` sections, parsed as octal (three or four digits, value at most `0777`), defaulting to `0660`. Setting `socket_mode` while the section's listen is TCP is a validation error, per the strict-config philosophy.
- **Validation**: one shared listen-address validator covers both sections and both families. Unix forms require an absolute path, no whitespace, and length within the OS sockaddr limit (107 bytes), so over-long paths fail with a clear message instead of a cryptic bind error. TCP forms reuse the existing host:port rules (IP, or a valid hostname, numeric port 0–65535).
- **Behavior change to flag in review**: `server.listen` previously had no format validation (only a non-empty check); it now validates exactly like `admin.listen`. Garbage that used to fail at bind time now fails at config load with a clearer message. Existing valid configs are unaffected.
- **Override timing**: the `--listen` override is applied after config validation, as today; override errors surface at bind time through the lifecycle module rather than at load.
- **New infra listen module**: one function turns a configured address into a listener. TCP is a passthrough. Unix paths get the full lifecycle:
  1. If the path exists, dial it with a short (~250ms) budget. A successful connect means a live listener — refuse to start with a clear error (a stopped-but-alive instance still answers at the kernel backlog level, so it counts as live). Connection refused means a stale file — unlink it. A dial timeout is treated conservatively as live and refuses to start; the operator can remove the file manually.
  2. Bind the socket, then `chmod` it to the configured mode, making permissions deterministic regardless of umask.
  3. Wrap the listener so `Close()` removes the socket file only if its inode still matches the one bound, so a restart race cannot delete a successor's socket.
- **Composition**: the app composition root uses the lifecycle module for both the auth and admin listeners; the serve/shutdown paths are unchanged since they already operate on a generic listener. Graceful shutdown thereby triggers socket cleanup. The startup log summary gains the socket mode when listening on a Unix socket; the existing listen field already renders the path.
- **HTTP behavior**: the server's protocol setup (HTTP/1.1 plus unencrypted HTTP/2) is untouched and works identically over a Unix socket, so the nginx auth snippet (`proxy_http_version 2;`, keepalive, fail-open `error_page` redirect) needs no changes — only the upstream `server` line becomes `server unix:/run/nauthd/nauthd.sock;`.
- **Admin listener**: accepts the same forms with the same lifecycle; bind/serve failures are logged while the auth listener keeps serving, and graceful shutdown covers both, exactly as with TCP.
- **Deployment documentation**: the nginx example doc gains a Unix transport section with the two-container recipe — a shared volume carrying the socket directory mounted into both the nginx and nauthd containers, with either matching container `user:`/GID to suit the default `0660`, or `socket_mode: 0666` with a root-owned volume directory (Postgres-style, where the directory itself is the access boundary).
- **ADR**: a new ADR in the repo's prose style records the probe-and-refuse stale-socket policy, chmod-after-bind, inode-checked cleanup, and the container permission tradeoff.
- **Non-creation policy**: nauthd never creates the socket's parent directory. The volume, `RuntimeDirectory=`, or a manual `mkdir` owns that; a missing directory is a clear bind error.
- **E2E**: the existing nginx end-to-end verification script gains a second pass with nauthd on a socket in its temporary directory and the nginx upstream pointed at it, running the full allow, deny-by-User-Agent, deny-by-CIDR, and fail-open-after-stopping-nauthd checks, entirely non-root.

## Testing Decisions

- A good test here asserts only externally observable behavior: drive the composed daemon with a real temp config, issue real HTTP requests over the socket, stat the socket file for existence and mode, capture log output, and check exit behavior — never internal helper calls or mock interactions.
- **Primary seam — the existing app composition seam** (the `seam_test` pattern: config YAML → `app.Run` → real listeners, requests, and logs). All runtime behavior is verified here: Decisions identical over the socket (allow, deny with Reject reason), socket file created with the configured mode, stale-file recovery (a dead socket file and a non-socket file are both unlinked and rebound), refusal to start while a live instance owns the socket, socket removal on graceful shutdown, unchanged admin-listener semantics over a socket, and the startup log summary.
- **Existing strict-config seam** (table-driven decode/validation tests): valid Unix forms for both sections, rejected forms (relative path, whitespace, empty, over-length), `socket_mode` parsing (valid octal, invalid digits, out-of-range), and `socket_mode`-with-TCP rejection.
- **Existing nginx e2e seam**: the full allow/deny/fail-open suite over the socket through real nginx, skipped when nginx is absent, matching the current script's structure and non-root guarantees.
- No new seams. The listen lifecycle module deliberately gets no dedicated unit-test seam; every behavior it has (probe, unlink, chmod, cleanup) is observable through the app composition seam.
- The one case not automated is the ambiguous probe timeout (a path that exists, answers nothing, and never refuses) — it is impractical to construct reliably and is instead documented in the ADR.
- Prior art: the app seam tests for auth Decisions and admin-listener lifecycle (start/serve/log/shutdown assertions), the strict-config decode tables, and the existing nginx e2e script.

## Out of Scope

- Abstract (`@name`) namespace sockets (invisible to filesystem permissions; a poor fit for the container recipe).
- systemd socket activation / inherited fd listeners.
- Creating the socket's parent directory.
- Any change to TCP listen behavior beyond the new format validation.
- Any change to the nginx auth contract, h2c protocol setup, TLS posture, or Decision/Ruleset semantics.
- Switching the manual spin-up script's nginx mode to the socket (optional follow-up; its TCP mode remains the default).
- UDP or any other listener family.

## Further Notes

- The companion plan at `plans/unix-socket-listener.md` carries the file-level checklist for implementation, including the concrete module and doc paths.
- The deployment driver for this feature: nginx and nauthd run as two separate Docker containers on one host, sharing a volume for the socket directory. That context is why `socket_mode` must be configurable rather than fixed — cross-container UID/GID alignment is not always available.
- Implementation order mirrors the plan: config validation first, then the lifecycle module, then composition wiring, then seams tests, then deploy/docs/ADR, then the e2e pass. The e2e findings (h2c over the socket, fail-open over the socket) should be recorded in the nginx example doc's runtime findings section, as previous verification runs were.
