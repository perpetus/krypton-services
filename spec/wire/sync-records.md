# Sync records v1

What the [envelopes](envelope.md) hold. The schemas are [common](common.proto), [segment](segment.proto), [device head](device-head.proto), [snapshot](snapshot.proto) and [membership](membership.proto). [Merge policies](merge-policies.md) defines what operations mean, and [sync procedure](sync-procedure.md) what a device does with all of this.

A record that breaks a rule here is damaged as a whole (`proto.body`). A discriminator that isn't listed needs a newer version (`proto.unsupported`).

## Encoding

Records use the Protobuf wire format with `proto3` schemas. Any library can write them. Readers are stricter than most libraries, so a record has one meaning:

- A field that isn't repeated appears at most once.
- A number fits the type of its field.
- Groups aren't allowed. Field number 0 isn't either.
- Lists of numbers may be packed or not.
- Unknown field numbers are skipped, whatever their type. They survive in the original envelope, which is what gets forwarded.
- Zero and empty values may be left out. A field whose schema says `optional`, and every identifier, is written even if it is zero or empty.
- Every other field that a record needs has to be there.
- A record is read only after its envelope was authenticated.

Field numbers are never used again. Removed ones are reserved.

| Value | Size |
|---|---|
| Tenant, vault, device and principal IDs, digests, snapshot and chunk IDs | 32 bytes |
| Collection and entity IDs, routes | 16 bytes |
| Epochs, sequences, Lamport values | Positive, up to 64 bits |

Every record starts with its `scope`. It has to equal the scope that the envelope was verified with: tenant, vault, flags, epoch and profile.

A device ID names one identity for its whole life. It is never used again after the device left the vault.

## Segments

A device's log is a chain of segments. Each one is immutable.

- **Place.** Sequences start at 1 and have no gaps. `previous_digest` is the SHA-256 digest of the previous segment's exact envelope. The first segment has none.
- **Content.** 1 to 4,096 operations, each with a payload of at most 32 KiB. Larger content goes into a chunk.
- **Order.** Only `first_lamport` is stored. Operation `i`, counted from 0, has the Lamport value `first_lamport + i`. Its **stamp** is `(lamport, device ID, sequence, i)`, compared in this order, with IDs compared as bytes. Stamps order all operations of a vault. `first_lamport` is greater than the last Lamport value of the same log and of every segment that `deps` names.
- **Dependencies.** `deps` says up to where the author had applied the other logs. It holds only the entries that grew since the author's previous segment, and never the author itself. An author that can't tell what its previous segment stated writes all of them. Readers check a log in order, so together the segments state the whole context.
- **Epoch.** The author uses the latest epoch that it knows. It must be allowed to write in that epoch.

A segment repeats nothing that follows from its place. That is why an operation has no ID or clock of its own.

## Device heads

The only object that its author replaces. It says where the author's log ends.

- `tip` is the last segment, with its digest and last Lamport value. A device that hasn't written anything has none.
- `applied` is how far the author has read every log. Its own entry equals the tip.
- `snapshots` names at most one snapshot per collection and at most 256 in all. `segments` is the sum of all sequences in the snapshot's frontier, so readers can compare snapshots without loading them.
- `gaps` names at most one segment per log that the device can't read, see [the sync procedure](sync-procedure.md). It is a request, not a statement about what is stored.

A reader keeps the newest head that it has seen of each device:

- It ignores a head with a lower sequence, a lower epoch, or an `applied` that isn't at least as far.
- The same sequence with another digest or Lamport value is a fork (`engine.chain_conflict`). So is a higher sequence without a higher Lamport value.

## Snapshots

One collection's merged state at one point of all logs.

- `frontier` has one entry per device whose log is covered, with digest and last Lamport value. So the next segment joins the right chain.
- `collection_state` uses the [merge policy](merge-policies.md)'s own encoding. Policy and version have to be the ones that the reader uses for this collection.
- `chunk_ids` lists the chunks that the state refers to, at most 65,536, each once.
- The ID is assigned before sealing. It is `keyed_id(routing key, "snapshot", 32 random bytes)` (ADR-17).
- A snapshot is accepted through the head that names it: by the digest of its exact envelope, and only if its frontier adds up to the `segments` stated there.
- A snapshot counts only if its frontier holds each removed device's log exactly up to the cutoff, or nothing of a device that has none. If it holds more, its author hadn't heard of the removal. If it holds less, nothing shows that this is part of the log that leads to the cutoff.
- The frontier names only devices that may write or once could.
- A signature says who wrote a snapshot, not that it is right. A reader has to [check where it ends](sync-procedure.md#snapshots-and-starting-over).

Snapshots hold no tombstones of their own. Each merge policy keeps the ones that it needs.

## Membership epochs

An epoch says who belongs to the vault, and gives each of them its key. The object at `m/<epoch>` is one immutable write.

**Body**, inside the envelope:

```text
count      2 bytes, unsigned big-endian
count x    member's device route (16 bytes) | epoch key wrapped for that member (1,201 bytes in kr-fips-1)
32 bytes   commitment to the epoch key
rest       the record, sealed under this epoch's own key
```

- The routes strictly ascend. They are exactly the routes of the record's members.
- Each wrap's associated data is `Krypton sync key wrap v1`, one zero byte, the scope as the [envelope](envelope.md) encodes it (`tenant_id` to `epoch`), and the route.
- A reader unwraps the epoch key, compares its [commitment](../profiles/kr-fips-1.md#keys-and-names) and only then opens the record. AES-GCM doesn't tie a ciphertext to one key. Without the commitment, a member could build one epoch that two others open with different keys and read as different records.
- The record's object key comes from the epoch key inside the wraps, like any other object that belongs to no collection.

**Record:**

- `members` has at most 4,096 entries and at least one owner. Public keys have the profile's exact sizes. A new member's keys have to be valid keys, otherwise the epoch isn't. Nobody could wrap a later epoch key for such a member.
- `previous_record_digest` is of the previous epoch's exact envelope.
- `previous_epoch_key` is the key of the epoch before. So one member's private key opens the newest epoch, and through it all of history. Data is never encrypted again when members or keys change.
- `routing_key` gives the names of stored objects. It is the same in every epoch.
- `cutoffs` has exactly one entry for each device that this epoch removes.

The first epoch has neither a previous digest nor a previous key. Every other epoch has both.

### Who may change what

The signer has to be a member of the epoch before.

| Reason | Signer | What changes | Key |
|---|---|---|---|
| `create` | The first owner | First epoch only | New |
| `add` | Owner, admin | Adds members | Same or new |
| `remove` | Owner, admin, tenant authority | Removes members | **New** |
| `rotate` | Owner, admin, tenant authority | Nothing | **New** |
| `role_change` | Owner, admin | Roles | Same or new |
| `recover` | User recovery | Adds one owner | Same |

- Only an owner adds, removes or changes owners, admins, recovery members and tenant authorities. A tenant authority may remove any of them.
- Tenant, vault, flags, profile, policy digest and routing key never change. Neither do an existing member's principal, keys, `added_by` and `unlock_route`.
- `added_by` is the signer that added the member. A new member's device ID has never been in the vault before.
- A personal vault has no escrow recovery and no tenant authority members.
- `unlock_route` exists for `user_recovery` only. See [ways to unlock](unlock.md).
- `recover` adds exactly one owner with new keys and the recovery member's principal. Everything else stays.
- **Whoever may write can't be demoted.** Its log would go on under an old epoch, and nobody could tell where it ends. Remove the device and let it join again with a new identity. Giving a reader the right to write is fine.

Owners, admins, devices and editors write. Commenters, readers, recovery members and tenant authorities don't.

### Cutoffs

A cutoff is the last segment of a removed device that counts: its sequence and the digest of its exact envelope, as far as the remover had applied that log. Without both, nothing that the device wrote counts (ADR-19).

- Nothing after the cutoff counts, whatever epoch it claims.
- A reader applies a removed device's log only after it has every segment from its own position up to the cutoff, linked by their digests and ending in the cutoff's digest. A removed device still knows its signing key, so a signature alone proves nothing any more.
- `deps` on a removed device beyond its cutoff are read as the cutoff. Their author hadn't heard of the removal yet.

## Not defined yet

- The inline tail and spilled ranges (ADR-16). Heads reserve their field numbers.
- Chunks as stored objects, garbage collection plans and inbox items.
- Tree compaction (ADR-18).
