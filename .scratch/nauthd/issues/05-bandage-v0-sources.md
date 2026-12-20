# 05: `bandage-v0` Sources

**What to build:** Support HTTP Sources with `format: bandage-v0`. A payload must contain `version: 0` (missing or other versions fail the payload). Only `reports` entries with `penalty.action == "reject"` become Rules; reports with `drop` or `limit-bandwidth` are ignored. Each accepted report uses its IP or CIDR `target` and `report.reason` (subject to built-in validation, `reason_regex`, and `reason_fallback` replacement so the Rule always lives). Timestamps, `expires_at` (not evaluated), tracker, sample, rule, and chain fields are ignored. Payload-level failures (non-200, invalid JSON, wrong shape, wrong version, size limit, transport errors after retries) abort the Refresh and preserve the last-good Ruleset; malformed individual entries are skipped with a warning and the all-skipped non-empty Source guard applies.

**Blocked by:** 03 (Refresh from `simple` HTTP Sources)

**Status:** ready-for-agent

- [ ] An HTTP `bandage-v0` Source with `version: 0` denies targets from `penalty.action == "reject"` reports and allows targets of `drop` and `limit-bandwidth` reports; the Reject reason uses `report.reason` (or fallback when invalid/regex-failing).
- [ ] Reports with `expires_at` in the past or `null` are treated identically (expiry ignored); timestamps, tracker, sample, rule, and chain are ignored; missing or non-zero `version` fails the payload.
- [ ] Malformed individual reports are skipped with a warning; an all-skipped non-empty Source fails the Refresh; payload/transport/size errors keep the last-good Ruleset.
- [ ] Behavior is verified through the assembled HTTP seam with fixture-shaped payloads served by `httptest`, and merged correctly alongside `simple` and inline Sources.
