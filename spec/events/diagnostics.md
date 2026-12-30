# S1 diagnostic events

Diagnostics describe operations. Audit records establish a security history, and metrics report aggregates. Hosts route the three streams independently. `EventSink::record` accepts an already structured event. Core crates return events to the host and never format or write logs. A failed step supplies a typed error, from which the host can construct one `operation.failed` event. Log the outer failure once and keep inner codes in the error cause chain.

## Fixed event fields

| Field | Type and meaning |
|---|---|
| `level` | `info`, `warning`, or `error`. Integrity and bug failures use error. Other failures use warning. |
| `name` | Stable event name from the table below |
| `trace_id`, `span_id` | W3C Trace Context IDs, 16 and 8 bytes |
| `component` | Stable component ID and typed version |
| `object`, `device` | Optional 16-byte keyed fingerprints scoped to the diagnostic deployment. Never expose raw IDs, object keys, paths or URLs. |
| `coordinate` | Optional tagged positive sequence or epoch |
| `attempt` | Positive 32-bit attempt number, starting at 1 |
| `count`, `bytes`, `sequences`, `frontier_devices` | Optional unsigned values. A sequence range is inclusive. |
| `digest` | Optional authenticated sealed-byte digest or a keyed diagnostic digest. Plaintext and secret-derived raw digests are excluded. |
| `code`, `causes` | Optional stable [error code](../errors/registry.md) and up to four typed cause codes. |

| Event name | Emission point and fields |
|---|---|
| `engine.head.observed` | One authenticated device-head observation. Epoch, tip sequence, accepted count of zero or one. |
| `engine.segment.staged`, `engine.segment.committed` | Stage or commit a complete segment. Sequence, operation count and sealed digest. |
| `engine.membership.staged`, `engine.membership.committed` | Validate or commit a whole membership epoch. Epoch, membership count and sealed digest. Authorized changes also have an audit action. |
| `engine.snapshot.committed` | The log started over. Number of snapshots used and width of the shared frontier. |
| `engine.gc.evaluated`, `engine.chunk_plan.created`, `engine.chunk_gc.evaluated` | Evaluate one inventory or plan. Candidate count and plan number where applicable. |
| `store.object.read`, `store.object.written`, `store.object.deleted` | One completed folder operation. Scoped key fingerprint plus byte or delete count. |
| `operation.failed` | One failed step. Stable error code and the error's redacted context. |

## Trace propagation and retention

Generate the per-operation root trace ID and span ID from injected entropy. One attempt can create a child span while preserving the root trace ID. An all-zero ID is invalid and is never transported. If trace creation itself fails, report the corresponding stable code with unavailable trace context. W3C version `00` serializes as `00-<32 lower hex>-<16 lower hex>-<2 lower hex>`. Accept remote context only at an authorized host boundary. Send `traceparent` to the service gateway. For a presigned store request, keep the trace locally and correlate to the returned provider request ID. [W3C Trace Context](https://www.w3.org/TR/trace-context/).

The host keeps 4,096 diagnostic events in memory and retains warnings and errors in two rotating 4 MiB files for up to 14 days, subject to the approved defaults in RFC 0001 §4.4. Exports require the user's action. Raw responses, key material, operation payloads, tenant data and permanent install IDs are outside this schema. The folder adapter maps OS error kinds to registered codes and emits no OS messages.

The free-plan gateway retains all errors (`4xx` and `5xx`), membership, pairing, authentication and budget-breaker records. Sample ordinary successful sync requests or count them as aggregates. Gateway diagnostics also expire after 14 days. Keep full IP addresses only in access-controlled abuse counters with a 72-hour maximum lifetime.
