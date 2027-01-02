# Sync object envelope v1

Segments, device heads, snapshots and membership epochs are stored in this envelope. Catalogs use their own, and so do [ways to unlock](unlock.md). All multibyte integers in it are unsigned big-endian. The encoded size is exactly `24 + body_size + 64` bytes.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Magic `KRSO` in ASCII |
| 4 | 1 | Major, `2` for membership and `1` for every other kind |
| 5 | 1 | Minor `0` |
| 6 | 1 | Kind, `1` segment, `2` device head, `3` snapshot, `4` membership |
| 7 | 1 | Profile, `1` for `kr-modern-1`, `2` for `kr-fips-1` |
| 8 | 1 | Codec `1`, Protobuf |
| 9 | 3 | Zero flags and reserved bytes |
| 12 | 4 | Sealed body size, excluding the header and signature |
| 16 | 8 | Membership epoch, positive |
| 24 | `body_size` | Profile-specific sealed body bytes |
| `24 + body_size` | 64 | Profile signature over the exact input below |

Body size is at least one byte and at most 1 MiB for segments, 64 KiB for device heads, and 16 MiB for snapshots and membership. Apply the same bounds to opened plaintext. An object that is larger than its kind allows is damaged: a host stops loading it, and the client treats it as invalid. Unsupported header values require an upgrade before application. Membership with major `1` had no commitment to its key. No release wrote it, so nobody reads it. Keep the exact original bytes when forwarding optional fields.

The epoch in the header tells a reader which epoch's members and key to try. It proves nothing until the signature verifies, because the signed context repeats it.

A body is one record, sealed under its own object key. Only a membership body has something in front of it, the epoch key wrapped for every member and a commitment to that key. [Sync records](sync-records.md#membership-epochs) defines that part. The signature covers all of it.

The object key comes from a collection key of the epoch in the header. Snapshots use their own collection's key. The other kinds belong to no collection and use the key of the all-zero collection ID. No collection is ever given that ID.

Construct the bound context in the following order. `key` is the exact ASCII protocol key from the [object layout](../layout/object-keys.md). The deployment mount prefix is outside the protocol namespace. The verifier obtains the scope and signer from verified membership or a provisioned genesis trust anchor.

| Field | Encoding |
|---|---|
| `tenant_id`, `vault_id` | 32 bytes each |
| `vault_flags` | One byte, `1` personal no escrow or `2` managed tenant |
| `epoch` | Positive 8-byte integer |
| `object_kind` | One byte, same value as header offset 6 |
| `key` | Two-byte length and exact key bytes |
| `header` | Exact 24 received bytes, or exact bytes emitted for a new object |

Signature input is ASCII `Krypton sync signature v1`, one zero byte, the bound context, and the exact sealed body. AEAD associated data is ASCII `Krypton sync AEAD v1`, one zero byte, and the bound context. The signer and opener use the vault's pinned profile. Ed25519 signatures are 64 raw bytes. P-256 signatures are 64-byte IEEE P1363. ADR-04 selects `kr-fips-1` for v1 and defers `kr-modern-1`. Signers and verifiers process the exact prefix and sealed body as ordered byte slices without copying the body or changing the profile algorithm. The profile contract supplies the sealed body shape and both cryptographic operations.

Receivers inspect only the fixed header and bounds first. Match kind and profile to the expected scope and key, then verify the signature before opening or parsing. Authenticate before returning plaintext. After opening, decode with the record bounds in [sync records](sync-records.md). Check decoded identifiers and epoch against the expected scope. Preserve unsupported original envelopes and surface the stable error code. Compression needs a codec number of its own. None is defined yet.

**Pinned objects.** Where a verified record states the SHA-256 digest of an exact envelope, a matching digest replaces the signature check. That applies to snapshots, which a signed head names, and to the epochs before a trusted one. Everything else stays the same: the header, the bounds, the scope and the seal.
