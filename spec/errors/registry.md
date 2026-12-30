# S1 error registry

Codes are stable public identifiers. The class drives caller behavior. The message key selects localized UI text. Details contain typed codes and diagnostics context. Hosts render those fields without adding payloads, full paths, full keys, URLs, or raw OS errors.

| Code | Meaning | Class | Retry rule | User-message key | Operator hint |
|---|---|---|---|---|---|
| `proto.size` | Framing or decoded body exceeds its bounds or is empty | integrity | Never on the same bytes | `sync.error.proto.size` | Check the object kind and transfer size. |
| `proto.framing` | Fixed framing is malformed | integrity | Never on the same bytes | `sync.error.proto.framing` | Compare the received header with the wire spec. |
| `proto.unsupported` | Wire version, profile, kind, flags or codec is unsupported | unsupported | After upgrade | `sync.error.proto.unsupported` | Retain the exact bytes and check the advertised version. |
| `proto.scope` | Header profile or object kind disagrees with the expected binding | integrity | Never on the same bytes | `sync.error.proto.scope` | Confirm the requested key and vault binding. |
| `proto.bad_signature` | Signature did not verify with the authorized key | integrity | Never on the same bytes | `sync.error.proto.bad_signature` | Compare the verified membership epoch and signer. |
| `proto.authentication` | Sealed body failed authentication | integrity | Never on the same bytes | `sync.error.proto.authentication` | Check the epoch key and exact associated data. |
| `proto.body` | Authenticated body violates its schema or negotiated bounds | integrity | Never on the same bytes | `sync.error.proto.body` | Keep the original bytes for inspection. |
| `crypto.key` | Required key is invalid or unavailable | auth | After restoring the key | `sync.error.crypto.key` | Check access to the relevant key handle. |
| `crypto.input` | Host passed an invalid cryptographic input | bug | Never automatically | `sync.error.crypto.input` | Check sizes and the selected profile at the call site. |
| `crypto.unavailable` | Host cannot provide the pinned profile | unsupported | After loading a compatible provider | `sync.error.crypto.unavailable` | Confirm the pinned profile is installed. |
| `trace.entropy` | The entropy source could not provide usable randomness | transient | Retry only after entropy recovers | `sync.error.trace.entropy` | Check the host entropy provider. |
| `trace.parent` | The traceparent header is invalid | integrity | Start a fresh trace at the trusted boundary | `sync.error.trace.parent` | Check HTTP trace propagation. |
| `engine.chain_gap` | The segment is not the next contiguous segment | transient | Fetch the missing prefix, then retry | `sync.error.engine.chain_gap` | Compare the applied frontier with the requested sequence. |
| `engine.chain_conflict` | Authenticated records disagree about an immutable chain point | integrity | Never on the same records | `sync.error.engine.chain_conflict` | Quarantine the conflicting history and compare digests. |
| `engine.invalid_op` | An operation violates segment or causal invariants | integrity | Never on the same bytes | `sync.error.engine.invalid_op` | Check operation indices, clocks and dependency references. |
| `engine.missing_dependency` | A causal prerequisite is missing | transient | Retry when its frontier advances | `sync.error.engine.missing_dependency` | Fetch the named device range. |
| `engine.stale_stage` | The state changed before a staged commit, or a change to the members is already waiting | conflict | Re-stage from durable state, or wait for the other change | `sync.error.engine.stale_stage` | Check for a concurrent apply or snapshot commit. |
| `engine.snapshot_cut` | The snapshots cannot safely advance the applied collection set | conflict | Select a compatible cut or replay to it | `sync.error.engine.snapshot_cut` | Check cuts, anchors and enabled collections. |
| `auth.denied` | The authenticated actor lacks permission | auth | After authority changes | `sync.error.auth.denied` | Check the actor role and collection write policy. |
| `auth.revoked` | A revoked writer exceeded its proven causal cutoff | auth | Never on the same record | `sync.error.auth.revoked` | Verify the relevant signed revocation entry. |
| `policy.denied` | Effective policy refused the operation | policy | After policy changes | `sync.error.policy.denied` | Inspect local or tenant policy. |
| `quota.exceeded` | A resource budget is exhausted | quota | After space or budget is restored | `sync.error.quota.exceeded` | Check available storage or retry budget. |
| `feature.position` | An ordered position or interval is invalid | integrity | Never on the same input | `sync.error.feature.position` | Check the normalized fractional indices. |
| `feature.position_exhausted` | The bounded interval cannot fit another position | conflict | After a supported reorder | `sync.error.feature.position_exhausted` | Check repeated insertions into the same interval. |
| `feature.conflict` | Two feature operations have the same stamp but different data | integrity | Never on the same input | `sync.error.feature.conflict` | Check the source operation IDs and chain. |
| `store.precondition_failed` | A create was claimed or immutable bytes already differ | conflict | Read the existing object, then rebase if applicable | `sync.error.store.precondition_failed` | Check for concurrent membership writers or device reuse. |
| `store.size` | A folder object exceeds the caller's read bound | integrity | Never with the same bound and bytes | `sync.error.store.size` | Check framing and unexpected writes. |
| `store.unsafe_path` | A folder entry is redirected or has an unexpected type | policy | After correcting the storage layout | `sync.error.store.unsafe_path` | Check root ownership, reparse points and symlinks. |
| `store.unsupported` | The requested key or filesystem operation is unsupported | unsupported | After choosing a compatible folder or operation | `sync.error.store.unsupported` | Check hard-link and replacement support. |
| `store.permission` | The filesystem refused access | auth | After restoring permission | `sync.error.store.permission` | Check access to the configured folder. |
| `store.busy` | The filesystem is busy, interrupted or temporarily disconnected, or another program keeps the file to itself | transient | Bounded retry | `sync.error.store.busy` | Check open handles and mount state. |
| `store.io` | The filesystem operation failed for an unclassified reason | transient | Bounded retry, then stop | `sync.error.store.io` | Check storage health without exporting paths. |
| `audit.clock` | Clock input is outside the representable audit timestamp range | bug | After clock correction | `sync.error.audit.clock` | Check host UTC clock and stored journal state. |
| `audit.record` | Audit outcome, cause or producer identity is invalid | bug | Never automatically | `sync.error.audit.record` | Check the action emission site. |
| `audit.head` | Audit chain or checkpoint does not match the journal head | integrity | Never automatically | `sync.error.audit.head` | Verify the durable checkpoint and retained anchor. |
| `audit.limit` | The audit counter reached its representable limit | bug | Never automatically | `sync.error.audit.limit` | Start a new explicitly linked producer journal. |
