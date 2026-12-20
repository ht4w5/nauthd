# 02: Replace deprecated h2c with standard-library unencrypted HTTP/2

**What to build:** Remove all use of the deprecated `golang.org/x/net/http2/h2c` package and the `golang.org/x/net/http2` package from production code and tests. Configure unencrypted HTTP/2 through the standard library's native HTTP server protocol settings in the application's server construction path, alongside HTTP/1.1 and HTTP/2 over TLS, preserving the existing HTTP interface. Update the h2c test to exercise the production server construction path on a real TCP listener using the standard library's unencrypted HTTP/2 client, asserting protocol major version 2 and the unchanged Decision response contract, and confirm HTTP/1.1 still works on the same server path. Tidy the module so the direct `golang.org/x/net` requirement is removed when unused.

**Blocked by:** 01 (Move daemon composition into internal/app)

**Status:** done

- [x] No production or test code imports the deprecated h2c package or `golang.org/x/net/http2`.
- [x] The application server construction path enables HTTP/1.1, HTTP/2 over TLS, and unencrypted HTTP/2 using standard-library protocol settings; the auth handler itself remains a plain transport-agnostic HTTP handler.
- [x] HTTP/1.1 and cleartext HTTP/2 are both served on the same configured listener, with no changes required to the nginx example configuration.
- [x] The h2c test starts the server through the production server construction and protocol configuration path on a real TCP listener and uses the standard library's unencrypted HTTP/2 transport configuration, asserting an HTTP/2 response with the expected Decision status, Reject reason header, and empty body.
- [x] The same server construction path is verified to still serve HTTP/1.1 requests correctly.
- [x] Module tidying removes the direct `golang.org/x/net` requirement when nothing else requires it; no external HTTP/2 replacement package is added.
- [x] The full test suite, race test suite, and Makefile build pass, and the h2c deprecation diagnostic is gone.

## Comments

Implemented on integration branch `feat/nauthd-runtime-cleanup` (commit `ba0a89d`, merged via integration branch). Production/test code uses Go `net/http` protocol settings (`SetHTTP1`, `SetHTTP2`, `SetUnencryptedHTTP2`); `go.mod` drops direct `golang.org/x/net`. The h2c/HTTP1 protocol test drives the full `app.Run` path on a real TCP listener using stdlib client transports. Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `38d262b`. Ticket closed.
