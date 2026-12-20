# nauthd

nauthd is an nginx `auth_request` backend that decides whether a request is allowed or denied based on its client IP and User-Agent, using deny rules fetched from ACL sources.

## Language

**Client identity**:
The pair of client IP and User-Agent that nginx supplies to nauthd for a request.

**Source**:
An origin of deny rules: either an HTTP endpoint in a supported wire format or a list of inline rules in config.
_Avoid_: upstream, feed, list, ACL list

**Rule**:
A deny condition for one target — an IP/CIDR or an exact User-Agent — together with one or more reasons.
_Avoid_: entry, finding, report, record

**Reason**:
A string explaining why a Rule exists. Reasons from overlapping rules are merged.
_Avoid_: tag, label, message

**Ruleset**:
An immutable snapshot of all merged Rules and the Whitelist, from which Decisions are made.
_Avoid_: policy, ACL, config

**Whitelist**:
The configured CIDRs that always allow a request regardless of matching deny Rules.
_Avoid_: allowlist, bypass

**Decision**:
The outcome of evaluating a Client identity against a Ruleset: allow, or deny with a Reject reason.
_Avoid_: verdict, result, authorization

**Reject reason**:
The deduplicated, sorted, colon-delimited concatenation of all Reasons matched by a denied request, reported to nginx for logging.
_Avoid_: reason header, error message

**Refresh**:
One cycle of fetching every Source, parsing and merging its Rules into a new Ruleset, and swapping it in; it either completes fully or leaves the current Ruleset unchanged.
_Avoid_: sync, reload, poll
