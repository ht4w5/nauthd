# 05: Docs, deploy snippet, and ADR for Unix transport

**What to build:** An operator deploying nginx and nauthd as two containers on one host can copy the finished Unix transport story: the example config documents the Unix listen form and `socket_mode` for both listeners (commented, dry-run clean); the reusable nginx deploy snippet shows the `server unix:...;` upstream alternative with a note that the auth snippet and h2c behavior are unchanged; the nginx example doc gains a Unix transport section with the two-container shared-volume permission recipe — matching `user:`/GID for the default `0660`, or `socket_mode: 0666` on a root-owned volume — citing the verified e2e findings; and a new ADR records the socket lifecycle policy.

**Blocked by:** 02, 03, 04 (documents both listeners and cites the e2e findings).

**Status:** done

- [x] The example config documents the Unix listen form and `socket_mode` for both the server and admin sections (commented), and dry-run on the example config still succeeds.
- [x] The reusable nginx deploy snippet shows the `server unix:/run/nauthd/nauthd.sock;` upstream alternative, noting that h2c, keepalive, and the auth snippet need no changes.
- [x] The nginx example doc gains a Unix transport section: the address form, `socket_mode`, the two-container shared-volume recipe with both permission options, and the e2e-verified findings for the socket pass.
- [x] A new ADR in the repo's prose style records the stale-socket probe-and-refuse policy (including the conservative timeout handling), chmod-after-bind, inode-checked cleanup on shutdown, and why `socket_mode` must be configurable for cross-container UID/GID setups.
- [x] The docs stay consistent with each other and with the landed behavior; full test suite, vet, and gofmt clean.

## Comments

Implemented on branch `unix/05-unix-transport-docs-adr` (commit `fc8c3f0`, fast-forwarded into integration branch `feat/unix-socket-listener`). Example config documents the Unix listen form and `socket_mode` for both sections (commented, dry-run verified); deploy snippet shows the `server unix:/run/nauthd/nauthd.sock;` upstream alternative with the h2c/keepalive note; `docs/nginx-example.md` gained the Unix transport section with both two-container permission recipes citing the e2e-verified findings; ADR `docs/adr/0003-unix-socket-listener.md` records the probe-and-refuse policy (including conservative timeout handling), chmod-after-bind, inode-checked cleanup, and the cross-container `socket_mode` tradeoff. `go test ./...`, `go vet ./...`, `gofmt -l .`, example-config `--dry-run`, and `nginx -t` on both snippets clean. Ticket closed.
