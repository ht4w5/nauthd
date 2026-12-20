# 01: Move daemon composition into internal/app

**What to build:** Extract all daemon composition and runtime lifecycle from the `cmd/nauthd` main package into a dedicated `internal/app` package behind a narrow options-and-run interface. Leave `cmd/nauthd` responsible only for signal wrapping, command-line argument parsing, pflag help, `--version` identity output, CLI-only flag validation, and delegating to the application wrapper. Preserve all existing behavior for Decisions, Sources, Refresh, logging, listen overrides, `--dry-run`, `--test-sources`, exit codes, output streams, and graceful shutdown. Move composition and behavior tests to the application package around the existing assembled HTTP and CLI seams. Transport behavior is unchanged in this slice; the deprecated h2c usage remains in the moved composition path.

**Blocked by:** None (can start immediately)

**Status:** done

- [x] `cmd/nauthd` only parses arguments, handles pflag help and `--version`, validates CLI-only flags, wraps process signals and exit codes, and delegates to `internal/app`; it does not directly wire Sources, the Ruleset store, the authorize use case, Refresh, logging, handler construction, server setup, or shutdown.
- [x] `internal/app` owns config loading and listen override application, dry-run handling, logger construction, Source and initial Ruleset assembly, store/authorize/refresh wiring, background Refresh startup, handler construction, listener and server setup, serving, graceful shutdown, and test-sources mode.
- [x] The application package exposes a narrow options-and-run surface carrying config path, listen override, log level/format choices including whether the log-level flag was explicitly set, dry-run mode, and test-sources mode, with run taking a context and output writers and returning an exit code.
- [x] pflag help, `--version`, invalid flag values, missing or invalid config, dry-run, test-sources, logging output, listen override, and graceful shutdown preserve their existing exit codes and stdout/stderr behavior.
- [x] Composition and behavior tests for the assembled HTTP interface, Sources, Refresh, retries and TLS, bandage parsing, Decisions, logging, operator modes that exercise composition, and graceful shutdown live with `internal/app` and pass using the existing high-level seams; CLI-focused tests remain in the CLI package and avoid application composition internals.
- [x] The full test suite, race test suite, and Makefile build pass with no behavior changes to the auth contract, Source formats, Reason rules, Whitelist, Reject reason, Refresh semantics, nginx example, or application identity.

## Comments

Implemented on integration branch `feat/nauthd-runtime-cleanup` (commit `f34f1d5`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`, and `make build`; code review fixes applied in `38d262b`. Ticket closed.
