# Additive reason union, no rule precedence

Rules from different ACL sources can overlap on the same client IP or User-Agent. We decided that every matching deny rule contributes its reason, and the reject reason reported to nginx is the deduplicated, sorted, colon-delimited union of all matched reasons; there is no per-source precedence or metric ordering.

We considered giving each source a static precedence weight and reporting only the winning rule's reason. We rejected that because the full set of contributing reasons is more useful for diagnosing a rejection, and precedence adds ordering configuration whose effect is invisible in nginx logs. The trade-off is that adding a new rule can change the Reject reason for requests already denied by an overlapping rule, and it can grow until capped by `server.max_reject_reason_bytes` (which must be at least the maximum valid Reason size, 256 bytes).
