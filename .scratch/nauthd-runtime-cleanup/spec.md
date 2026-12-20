Status: ready-for-agent

## Problem Statement

Maintainers building and checking nauthd see a deprecation diagnostic for `golang.org/x/net/http2/h2c`, an unmaintained package used to serve unencrypted HTTP/2 for nginx-to-nauthd traffic. This leaves the build depending on a deprecated transport package even though the Go standard library now supports unencrypted HTTP/2 directly, and it adds an unnecessary direct `golang.org/x/net` dependency.

Separately, the daemon's composition lives in the `cmd/nauthd` main package: configuration loading and overrides, logger construction, Source and Ruleset assembly, store/authorize/refresh wiring, handler creation, listener and server setup, protocol configuration, graceful shutdown, and operator modes are all mixed with flag parsing. Developers cannot exercise or reuse the assembled application without going through package-internal `main` helpers, and CLI tests are coupled to those internals instead of to a clear application boundary.

## Solution

Replace the deprecated `h2c` package with the standard library's native unencrypted HTTP/2 server support, preserving the existing HTTP interface: HTTP/1.1 and cleartext HTTP/2 remain available on the configured listener, and the allow/deny response contract, Reject reason header, Refresh behavior, and graceful shutdown are unchanged.

Move all application composition and runtime lifecycle into a dedicated `internal/app` package. Leave `cmd/nauthd` responsible only for parsing command-line arguments, handling pflag help and identity version output, validating CLI-only flag values, and invoking a simple application wrapper with a narrow options interface. Reorganize tests around the existing assembled HTTP and CLI seams so behavior is tested through the application boundary rather than through `main` internals, and remove the now-unneeded `golang.org/x/net` dependency.

## User Stories

1. As a maintainer, I want nauthd to stop importing the deprecated `h2c` package, so that builds and editor diagnostics no longer report a deprecated dependency.
2. As a maintainer, I want unencrypted HTTP/2 support to come from the Go standard library, so that nauthd relies on a maintained transport implementation.
3. As a maintainer, I want the module to drop the direct `golang.org/x/net` dependency when nothing else uses it, so that the dependency graph stays minimal.
4. As an operator, I want HTTP/1.1 requests to the configured listen address to continue working, so that existing health checks, probes, or tools using HTTP/1.1 are unaffected.
5. As an operator, I want cleartext HTTP/2 requests from nginx to the configured listen address to continue working on the same port, so that the example nginx configuration with `http2 on` and `proxy_http_version 2` keeps working without changes.
6. As an operator, I want HTTP/2 over TLS to remain available automatically if a TLS listener is added later, so that enabling TLS does not require a separate HTTP/2 setup.
7. As an nginx operator, I want any HTTP method and path to remain accepted and the request body ignored, so that the single auth endpoint can serve arbitrary locations.
8. As an nginx operator, I want allowed requests to continue receiving HTTP 200 with no body and no `Nauthd-Reject-Reason`, so that the response contract is unchanged.
9. As an nginx operator, I want denied requests to continue receiving HTTP 403 with `Nauthd-Reject-Reason` derived from the current Ruleset, so that access logs and fail-open behavior are unaffected.
10. As an operator, I want the h2c switch not to alter `Nauthd-Real-IP` parsing, Client identity matching, Whitelist precedence, or Reject reason merging, so that transport maintenance cannot change Decisions.
11. As an operator, I want the first Refresh to continue running in the background while the initial Ruleset is served, so that startup behavior is unchanged.
12. As an operator, I want Refresh all-or-nothing swapping and last-good serving to remain untouched, so that transport and composition cleanup does not risk rule correctness.
13. As an operator, I want Source construction for inline, `simple`, and `bandage-v0` Sources to behave exactly as before, so that existing configs keep working.
14. As an operator, I want logging configuration, `--listen` overrides, and log level/format behavior to remain unchanged, so that service-manager integrations do not break.
15. As an operator, I want `--dry-run` to continue validating config without starting a server or fetching Sources, so that CI checks remain safe.
16. As an operator, I want `--test-sources` to continue using the real Source construction and fetch pipeline and reporting the same counts and errors, so that pre-deployment diagnostics remain trustworthy.
17. As an operator, I want `--version` and pflag's built-in help to keep their current output and exit behavior, so that scripts and operators see no change.
18. As an operator, I want invalid CLI flag values to keep producing the existing nonzero exit behavior before any application work starts, so that flag mistakes fail fast.
19. As an operator, I want missing or invalid config files to keep failing with a nonzero exit and an error on stderr, so that startup failures remain clear.
20. As an operator, I want termination signals to trigger graceful shutdown that drains in-flight requests, so that deployment restarts remain clean.
21. As a developer, I want all application composition to live in `internal/app`, so that the daemon's wiring has a clear home separate from the executable entry point.
22. As a developer, I want `cmd/nauthd` to contain only argument parsing and a thin wrapper, so that changing runtime wiring does not require editing flag parsing code.
23. As a developer, I want `internal/app` to expose only a narrow application entry surface (options and run behavior), so that tests and the CLI wrapper depend on intent rather than internal wiring details.
24. As a developer, I want signal handling and the process exit-code wrapper to stay in the CLI entry package while application lifecycle stays in `internal/app`, so that the boundary between process concerns and daemon concerns is unambiguous.
25. As a developer, I want config loading, override application, logger setup, Source and Ruleset assembly, store/authorize/refresh wiring, handler creation, server protocol configuration, listening, and shutdown to be owned by `internal/app`, so that the assembled service can be exercised without package `main` internals.
26. As a developer, I want the handler package to remain a plain transport-agnostic HTTP handler, so that it does not own protocol negotiation and stays easy to test.
27. As a developer, I want unencrypted HTTP/2 negotiation to be configured on the server in the application composition path, so that the production server and protocol tests use the same setup.
28. As a developer, I want the existing assembled HTTP seam and CLI seam to remain the primary test seams, so that the refactor does not introduce a proliferation of new seams.
29. As a developer, I want h2c behavior tests to exercise the production server construction path instead of independently configured `httptest` defaults, so that a wiring regression would fail the test.
30. As a developer, I want h2c client tests to use the standard library's unencrypted HTTP/2 transport configuration rather than the deprecated/extra `x/net/http2` client, so that the test dependency graph matches production.
31. As a developer, I want behavior tests for Sources, Refresh, Decisions, logging, and graceful shutdown to live alongside the application composition package, so that they test the assembled service through the highest seam.
32. As a developer, I want CLI tests to stay focused on flag parsing, help/version behavior, and the thin wrapper, so that changes to application internals do not force unrelated CLI test churn.
33. As a developer, I want the existing race-safety and concurrent-refresh coverage to keep passing under `go test -race`, so that moving composition code does not introduce races.
34. As a developer, I want existing domain, config, Source, and identity tests to remain unchanged unless their imports or seams require adaptation, so that the refactor stays narrowly scoped.
35. As a maintainer, I want the repository to build with the existing Makefile targets and injected application identity, so that release and verification workflows continue working.
36. As a maintainer, I want documentation and examples to remain behaviorally accurate without needing nginx or config changes, so that operators do not have to relearn deployment details.

## Implementation Decisions

- **Transport decision**: Remove all production and test imports of `golang.org/x/net/http2/h2c` and `golang.org/x/net/http2`. Configure unencrypted HTTP/2 through the standard library's `net/http` server protocol settings, enabling HTTP/1.1, HTTP/2 over TLS, and unencrypted HTTP/2 on the server that serves the auth handler. No handler middleware wrapper is used.
- **Handler boundary**: The `internal/infra/http` handler remains a plain `net/http` handler depending only on an authorizer abstraction. Protocol negotiation is owned by server construction in `internal/app`, not by the handler.
- **Test client transport**: h2c tests use the standard library's `net/http` transport configured for unencrypted HTTP/2 only, and assert protocol major version 2 as well as the existing Decision response contract. This removes the test-only dependency on `golang.org/x/net/http2`.
- **Dependency cleanup**: After removing all `x/net` HTTP/2 imports, run module tidying to drop `golang.org/x/net` from the module requirements if nothing else in the dependency graph needs it directly. Do not replace it with another external HTTP/2 package.
- **Composition package**: Add a root `internal/app` package responsible for daemon composition and lifecycle. It owns config loading, applying the listen override, handling dry-run, constructing the logger, constructing Sources and the initial Ruleset, wiring the store, authorize use case, handler, and Refresh service, starting the background Refresh, constructing the HTTP server with protocol settings, listening, serving, and graceful shutdown.
- **Application interface**: `internal/app` exposes a small options value carrying the config path, listen override, log level and format choices (including whether the log-level flag was explicitly provided), dry-run mode, and test-sources mode. It exposes a run behavior taking a context and output writers and returning a process exit code, matching the behavior previously owned by the main package. Other construction helpers remain unexported unless a genuine external caller needs them.
- **CLI package**: `cmd/nauthd` keeps process signal context setup, pflag flag definition and parsing, built-in help handling, `--version` identity summary output, CLI-only validation of log format, log-level override values, and non-empty listen override, and then delegates to `internal/app`. It does not import infrastructure, domain, or Source packages directly.
- **Operator mode ownership**: Dry-run and test-sources behavior move into the application composition package together with config loading, logger setup, and Source construction, so both modes use the same real pipeline as normal serving. The CLI package only passes the selected mode through the options value.
- **Exit-code compatibility**: Preserve current exit semantics: pflag help returns success, flag parse/validation failures return the existing usage error code, version output returns success, config load and runtime failures return the existing failure code, dry-run succeeds only for valid config, and test-sources returns nonzero if any Source fails.
- **Error-output compatibility**: Preserve where errors and mode output are written: flag and stderr diagnostics go to the provided stderr writer, help and version output go to the provided stdout writer, and test-sources per-Source summaries remain on stdout with errors on stderr.
- **Server protocol compatibility**: The server configuration must serve both HTTP/1.1 and unencrypted HTTP/2 on the same `net.TCP` listener. Enabling HTTP/2 over TLS in the protocol set keeps future TLS listener support consistent with the existing requirement that HTTP/2 over TLS works automatically if TLS is added, without adding a TLS listener in this work.
- **No behavior changes**: The config schema, CLI flags and defaults, Source wire formats, Reason rules, Whitelist, Decision contract, Refresh semantics, logging fields/messages, nginx example, Makefile targets, and identity behavior are unchanged.
- **Test seam placement**: Prefer existing seams. The primary seam remains the assembled HTTP auth interface driven by real HTTP requests against the assembled application, and the secondary seam remains the CLI entry behavior. For h2c, the test must exercise the application's actual server construction path rather than creating an independently configured `httptest.Server`, because protocol negotiation now lives in server configuration rather than in handler middleware. This is the same assembled-application seam, not a new public API.
- **Test organization**: Move composition and behavior tests (assembled HTTP decisions, Source and Refresh behavior, transport/TLS retries, bandage parsing, logging, operator modes that exercise composition, and graceful shutdown) into the `internal/app` package with its shared test helpers. Keep CLI-focused tests in `cmd/nauthd` covering flag parsing, help, version, invalid flag handling, and the thin wrapper. Package-internal tests may use unexported helpers, but assertions should remain on observable HTTP/CLI behavior.
- **Historical docs**: Treat previous feature specs and plans as historical design artifacts. Do not rewrite them to remove references to the old transport package; only update current-facing documentation if it would otherwise instruct maintainers to import the deprecated package.

## Testing Decisions

- **Good tests**: Assert observable behavior at a public or application seam rather than internal call structure. For the HTTP seam, assert status codes, headers, bodies, protocol major version, and observable Ruleset changes after Refresh. For the CLI seam, assert exit codes and stdout/stderr contents. Avoid tests that assert which unexported helper was called or the internal module layout.
- **Primary seam — assembled HTTP auth interface**: Continue driving the real handler, authorize use case, store, Refresh service, and domain logic through real HTTP requests, with HTTP Sources served by `httptest` servers and configs loaded through the same config path as production. This seam covers the auth response contract, Client identity header handling, Decisions, Whitelist, Reject reason union and byte cap, inline/`simple`/`bandage-v0` Source behavior, retries and TLS, Refresh all-or-nothing behavior, concurrent requests, and h2c protocol negotiation.
- **h2c protocol coverage**: The h2c test must start the application server using the same server construction/protocol configuration used in production, on a real TCP listener, and make a request with the standard library's unencrypted HTTP/2 client configuration. It must assert the response uses HTTP/2, returns the expected Decision status and Reject reason, and has an empty body. The test should also confirm HTTP/1.1 still works on the same server path so protocol negotiation is not accidentally h2c-only.
- **CLI seam — argument parsing and wrapper**: Exercise flag parsing, pflag help, `--version` identity summary output, invalid log-format/log-level behavior, missing default config behavior, `--listen` override validation, and `--dry-run`/`--test-sources` delegation through the thin wrapper. Keep tests independent of application composition internals.
- **Application composition tests**: Test dry-run (no network activity), test-sources counts and failure propagation, logging output destination, listen override, graceful shutdown draining in-flight requests, and concurrent Refresh swapping through `internal/app`'s run behavior or the assembled HTTP seam.
- **Prior art**: Reuse the existing table-driven behavior tests, `httptest` Source servers, short-interval Refresh polling helpers, seam config helpers, and CLI tests from the initial `nauthd` implementation. Adapt imports and package placement rather than inventing new harnesses.
- **Race testing**: Run the full suite under `go test -race`, preserving concurrent request and Ruleset swap coverage.
- **Build/verification**: Verify with formatting, focused package tests, `go test ./...`, `go test -race ./...`, and the Makefile build. Confirm no deprecated `h2c` import remains and that module tidying no longer lists `golang.org/x/net` as a direct requirement.

## Out of Scope

- Changing the auth request/response contract, header names, status codes, or no-body behavior.
- Changing the nginx example configuration or fail-open behavior.
- Changing the config schema, CLI flags, defaults, help text, version output format, or exit-code behavior.
- Changing Source wire formats, Reason validation/fallback/regex rules, Whitelist semantics, Reject reason joining/cap, or Refresh scheduling and all-or-nothing semantics.
- Adding a TLS listener, certificate configuration, HTTP/3, WebSockets, or other transport features.
- Hot reloading config or Sources.
- Adding metrics, health/readiness endpoints, or new operator modes.
- Refactoring domain matching, Source parsers, config loading internals, or the responsibilities of the existing authorize, refresh, and store packages beyond wiring them from the new composition package.
- Introducing a new public API package outside the module or exposing composition helpers for external consumers.
- Rewriting historical feature specs and plans that mention the old transport dependency.
- Updating generated binaries or changing release/Makefile injection behavior beyond verifying existing targets still work.

## Further Notes

- The module targets Go 1.27.4; the standard library's server and transport protocol settings for unencrypted HTTP/2 are available, so no replacement external dependency is needed.
- The existing design decisions remain valid: ADR-0001 (additive reason union, no rule precedence) and ADR-0002 (all-or-nothing refresh with last-good serving and fail-open at nginx). This work does not contradict them.
- Use the canonical vocabulary in `GLOSSARY.md` when naming concepts in code, tests, and follow-up tickets: Client identity, Source, Rule, Reason, Ruleset, Whitelist, Decision, Reject reason, Refresh.
- The key behavioral risk in moving h2c from a handler wrapper to server protocol configuration is that tests configured through plain `httptest` defaults may not exercise production server negotiation. The testing plan explicitly closes that gap by exercising the production server construction path.
- No prototype is needed; the change is a transport migration and a package-boundary extraction preserving documented behavior.
