# S1 audit schema v1

Each producer keeps its own chain, scoped to one tenant. Membership changes are signed, chained records first. A local audit event can link a successful membership change by the verified epoch and envelope digest. Each attempted action has one audit outcome. This includes refusals and failed attempts, which cannot be represented by a successful membership epoch. Hosts must instrument the action boundaries listed below. The engine provides typed records, staging, checkpointing and the `AuditSink` contract.

## Fields

| Field | Type and meaning |
|---|---|
| `schema_version` | `1` |
| `event_id` | UUIDv7. Use 48 bits of UTC milliseconds, version 7, RFC variant, and 74 bits seeded by injected entropy. Within one millisecond, and across a backward clock adjustment, advance those bits to preserve producer order. If they are exhausted, stop rather than reuse an ID. |
| `prev_event_hash` | SHA-256 of the preceding exact record preimage. All-zero 32 bytes for the first event. |
| `time`, `time_source` | Observed UTC Unix milliseconds and `client` or `server`. Chain order uses the journal sequence, including during clock adjustments. |
| `tenant_id`, `producer`, `sequence` | Typed 32-byte tenant ID, scoped 16-byte producer fingerprint and positive per-producer sequence. |
| `actor` | Optional scoped 32-byte principal ID, 16-byte device fingerprint and typed role. Unauthenticated refusals can leave these absent. |
| `target` | Typed vault route or device, share or storage fingerprint, 16 bytes |
| `action`, `outcome` | Stable action name and one of `success`, `denied`, or `failed` |
| `reason_code` | Stable error code required for a denial or failure and absent for success |
| `trace_id`, `client_version` | Nonzero 16-byte trace ID and four unsigned 16-bit version components |
| `ip_asn` | Optional unsigned 32-bit ASN, server only |
| `membership` | Optional verified epoch and immutable record digest. Required on applicable successful membership transitions. |

The schema accepts typed IDs, enums, fingerprints and codes. It has no free-form value fields for titles, content, URLs, network addresses, key material or credentials. Scope and label audit exports so data from different tenants and producers stay distinguishable. [RFC 9562 UUIDv7](https://www.rfc-editor.org/rfc/rfc9562.html#name-uuid-version-7).

## S1 actions

| Action | Emit once per attempt at |
|---|---|
| `membership.vault.create` | Claim or verify a genesis creation by the provisioned owner |
| `membership.device.add` | Authorize and claim a membership add |
| `membership.device.revoke` | Authorize and claim the revoking epoch |
| `membership.role.change` | Authorize and claim a membership role change |
| `membership.key.rotate` | Authorize and claim an explicit epoch rotation |
| `pairing.attempt` | Accept, deny or fail an enrollment attempt |
| `membership.recovery.use` | Record one recovery membership attempt. A success has a `user_recovery` actor, the new Owner device as target, and the committed epoch and record digest. Denials and failures carry their reason code. |
| `policy.change`, `policy.refused` | Change effective policy or refuse an attempted action under it |
| `local.export`, `local.storage.change` | Export user-authorized data or change its configured destination |
| `gc.admin.collect`, `gc.revocation.collect` | Attempt GC beyond an ordinary author's own retention work |
| `integrity.quarantine` | Quarantine input after an integrity failure |

Pairing, recovery, managed policy and export integration require a later host. Replaying or downloading a record does not start a fresh attempt. A host that receives an authoritative membership record may present its authenticated history directly. Conditions and proofs are recorded separately from diagnostic events.

## Exact bytes and checkpoints

Hash the frozen typed record in the following encoding. Persist the record's bytes and resulting digest. Never reserialize exported JSON to verify it. Integers are unsigned big-endian. `optional(N)` is a byte `0` for absence or `1` followed by `N` bytes. `label` is one byte of length followed by the constant ASCII bytes. Zero length means absence for `reason_code`.

1. ASCII `Krypton audit event v1`, one zero byte, `schema_version` (1), `event_id` (16), `prev_event_hash` (32), `time` (8), `time_source` (1, client `1` and server `2`).
2. `tenant_id` (32), `producer` (16), `sequence` (8), optional principal (32), optional device (16), role (1, `0` absent or membership `Role` number). Role `7` is reserved. User recovery is `9` and escrow recovery is `10`.
3. Target kind (1, vault `1`, device `2`, share `3`, storage `4`), target ID (16), action label, outcome (1, success `1`, denied `2`, failed `3`), reason label.
4. `trace_id` (16), client version (four 2-byte parts), optional ASN (4), optional epoch (8) and the 32-byte digest present exactly when that epoch is present.

A checkpoint signs ASCII `Krypton audit checkpoint v1`, one zero byte, tenant ID (32), producer fingerprint (16), sequence (8), event UUID (16), event hash (32), and checkpoint UTC milliseconds (8), in that order. Use the producer's configured pinned signing identity. The sink persists a due checkpoint atomically with its append. It compares the expected predecessor and treats a retry of the same prepared bytes as idempotent. A separately requested checkpoint may advance the signed head only when it matches the journal. Exports contain exact records, checkpoints, and the previous retained checkpoint or external anchor. An auditor compares them with its latest trusted checkpoint to detect gaps or truncation, since a withheld never-exported tail cannot be detected from a prefix alone.

## Checkpoint scheduling

An append that reaches 256 unsigned events signs and persists a checkpoint for its resulting chain head in the same journal transaction. The host also evaluates the daily threshold on an audit append, an activity event the host already handles, or orderly shutdown. At the first such opportunity at or after 24 hours from the last successful checkpoint, sign the current head if there are unsigned events. For a new chain, count from its first unsigned event. When an append is the opportunity, include that event in the checkpoint. On activity or shutdown without an append, check the existing head through `checkpoint_if_due` without creating an audit event. Use the injected clock and the journal's durable checkpoint time. A backward clock adjustment does not satisfy the elapsed-time threshold.

Schedule no idle timer, wakeup or request for this purpose (R15). The elapsed 24 hours make a checkpoint due, and an idle host may remain overdue until its next opportunity. An inactivity gap without unsigned records needs no fresh checkpoint. If signing or persistence fails, keep the prior checkpoint as the trusted head and retry at a later eligible opportunity. Hosts keep the journal open long enough to attempt a due checkpoint on orderly shutdown. An unexpected process stop leaves the pending chain state for the next activity after restart.

## Retention and repeat observations

Keep up to one year and at most 10,000 local audit events. Membership keeps its signed history for the vault's lifetime. Preserve a signed checkpoint anchor when pruning. Tenant policy may set managed audit retention. UI, JSON Lines and enterprise mapping are host deliverables.

Deduplicate repeat observations of the same `integrity.quarantine` or `pairing.attempt` within the host's bounded correlation window. Use an authenticated attempt identifier scoped by action and trace, or the host's immutable quarantine record identifier. Preserve the first outcome and aggregate repeat counts separately. Each distinct attempt, including denied pairing, has its own record. A new target or a new trusted attempt identifier starts a separate action. Never rewrite a signed event or fold membership changes into the deduplicated stream.
