# 06: Strict config validation and operator CLI modes

**What to build:** Finish strict configuration handling and operator diagnostics. YAML decoding rejects unknown keys; validation requires at least one Source, unique Source names, `refresh.interval > 0`, positive timeouts/retries/`max_bytes`/`max_reject_reason_bytes`, valid format/type enums, HTTP Sources with an `http`/`https` URL and format, inline Sources with `entries` and without `url`/`format`, TLS field pairing rules, valid regexes, and a `reason_fallback` (or its Source-name default) that passes built-in Reason validation and `reason_regex`. Add `--dry-run` (loads and validates config, performs no network activity, exits 0/nonzero) and `--test-sources` (runs every configured Source through the same fetch/parse pipeline once, prints per-Source counts of Rules and skipped entries plus errors, and exits nonzero on any error), plus Makefile targets for both. The default config path remains `./config.yaml`.

**Blocked by:** 04 (Robust HTTP transport: retries and TLS/mTLS), 05 (`bandage-v0` Sources)

**Status:** done

- [x] Unknown YAML keys, zero Sources, duplicate names, non-positive intervals/limits/timeouts, invalid enums/URLs/regexes, missing type-required fields, forbidden inline/http cross-fields, bad TLS pairs, `http://` + `tls`, and fallback values failing built-in validation or `reason_regex` are all rejected with nonzero exit.
- [x] A valid config containing all Source types passes validation; inline entry reasons failing built-in validation or regex are replaced by `reason_fallback` rather than rejected.
- [x] `--dry-run` validates only (no network requests attempted) and exits 0 for valid config, nonzero for invalid config, including with a missing default `./config.yaml`.
- [x] `--test-sources` fetches and parses all configured Sources once through the real pipeline (selection rules, fallback/regex, size/retry/TLS) and reports per-Source Rule counts, skipped-entry counts, and errors; exits 0 only when every Source succeeds, including cases with skipped entries and all-skipped failure.
- [x] Makefile `dry-run` and `test-sources` targets work; CLI modes are verified at the process/CLI seam.

## Comments

Implemented on integration branch `feat/nauthd` (commit `d3873a1`, merged via integration branch). Acceptance criteria verified with `go test ./...`, `go test -race ./...`, and `make build`; code review fixes applied in `df9d42b`. Ticket closed.
