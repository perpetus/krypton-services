# Sync procedure v1

What a device does with the [records](sync-records.md), and in which order. Everything here is needed so that devices agree and nothing gets lost. Numbers marked *(tuning)* may differ between implementations.

The store is not trusted. It can lose, withhold, repeat and mix up objects, and answer late. It can't change one without being noticed.

## The journal

Each device has a journal on its own disk. The host writes each batch in one transaction and gives all of it back at the start.

- **Save first.** A sealed object is saved before it is sent, and a retry sends the same bytes. Nothing leaves the device while a save is under way.
- **No key is stored in the clear.** The journal keeps the sealed epochs as they are. The device's private keys stay outside it, where the system protects them.
- **An older copy is safe.** At its first contact in a session, a device reads its own head. If that head knows more than the journal, the device reads the missing part of its own log and of the others' before it writes anything. If the head contradicts the journal, two devices share one identity. Then this one stops and joins again as a new device.

## Writing

1. Save the user's edits as drafts. A newer edit replaces the drafts that it makes pointless.
2. Seal all drafts into segments before applying anything new from others. Otherwise an edit would look newer than changes that the user hadn't seen.
3. Save the sealed segments, then store them. They may go out side by side *(16)*.
4. Store the snapshots that are due.
5. Store the head, only after everything that it names is stored.

A segment never replaces another one. If something else is stored under its key, another device writes under the same identity: stop.

A device that only reads still stores its head now and then *(every 64 applied segments)*, if it may write. Others need that for garbage collection. A new vault's first epoch is stored before anything else.

## Reading

1. Probe `m/<n + 1>`, where `n` is the latest epoch known, until one is missing. The first check has to reach the store itself, because a cache can remember that something was missing.
2. Read the head of every other device that may write. Removed devices need none, their cutoff says enough.
3. Fetch the missing segments by their keys *(16 per device at a time)*. Never list anything.
4. Check each one: envelope, author, place in the chain, dependencies.
5. Apply a segment when everything that it depends on is applied. Different logs may go in any order.
6. Hand the result to the browser's own data. Skip an entity that the user has changed since, it follows later.

**An object from a newer epoch** isn't an error. Read that epoch first, then the object.

**A damaged log** stops only that device's log. The others go on, and the damaged one is tried again with the next sync.

**A missing segment** can have been collected. Read the heads again, then start over from snapshots that cover it. If there are none, treat the log as damaged.

## Epochs

- **One winner.** Epochs are created without replacing anything. Two devices that want the same number can't both succeed. The loser reads the winner's epoch, checks its own change against it and tries the next number.
- **Judging.** Try the keys of the members who may change members. Check the signature, find the own wrap, open the record, then apply the rules in [sync records](sync-records.md#who-may-change-what). An epoch that such a member signed and that has no wrap for this device means that it was removed.
- **Garbage in the slot.** Anyone who can write to the store can fill the next slot. If no member signed it, syncing goes on and only changes to the members fail. The user has to hear about it.
- **Signed but not understood.** If a member did sign it, it may carry a new key. Nothing goes out any more in this session, because it could be under the old one.
- **After a removal or a rotation**, the device that did it writes new snapshots of every collection. Then nobody needs the old key for the current data any more.

## Snapshots and starting over

A snapshot is due *(256 segments after the best one that is known, plus 32 for each writer with a lower ID)*. So usually one device writes it. A device writes one only when it has applied everything that it knows of. A state that doesn't fit in one object isn't written.

A device starts over from snapshots when

- it is new;
- it is far behind *(64 segments)*, and there is a better snapshot of every collection;
- a segment is gone;
- it has applied something of a removed device that doesn't count any more. Then it has to, even without a snapshot.

How:

1. For each collection, take the announced snapshot that covers the most. If it is missing or invalid, take the next one.
2. The common starting point is, for every device, the lowest sequence that all these snapshots cover. A collection without a snapshot covers nothing.
3. Read the logs from there. Skip each operation that its own collection's snapshot already covers.
4. Until the logs are as far as they were before, neither write nor hand anything to the browser. Otherwise the user would see older data.
5. Then the browser compares everything once. What the vault once had and doesn't have any more was deleted. What it never had is new and becomes an edit.

Snapshots that contradict each other or this device's own knowledge are left out. The logs decide.

## Joining

**Invited.** A device that belongs to the vault adds the new one and passes on the vault's locator, the epoch and its digest. How the two devices prove to each other who they are belongs to pairing, which isn't defined here yet.

**With a passkey or a recovery key.** See [ways to unlock](unlock.md#getting-in).

Then in both cases:

1. Read all epochs up to the trusted one. That one is accepted by its digest.
2. Unwrap its key, open the record, and go back epoch by epoch: each record holds the digest and the key of the one before.
3. Go forward from the first epoch and check every signature and every rule.
4. Read the later epochs, then the data.

## When a device stops

| Reason | What it means | What helps |
|---|---|---|
| `auth.revoked` | The device was removed | Join again as a new device |
| `engine.chain_conflict` on its own log | Two devices share one identity, for example after a disk was copied | Join again as a new device |
| Anything else on its own log | The journal or the store is damaged | Open the journal again. If that fails, join again as a new device |

A batch that wasn't saved when it stopped is dropped. The journal then still holds the last good state. Drafts stay in the journal. A host has to carry them over when the device joins again.

## Garbage collection

The engine can decide what may go. No client deletes data yet, only objects of removed ways to unlock.

- **Own segments** may go once a snapshot covers them that is older than the grace period *(7 days)* and that another active writer has announced too. In a vault with one active writer, the old enough snapshot is enough.
- **Another device's segments** may be deleted by an owner or admin when two snapshots that are older than the grace period cover them. For a removed device, one snapshot from the epoch of its removal or later is enough.
- A snapshot has to cover the segment for **every** collection that the segment touches.
- **Only snapshots that stay valid count.** One from before a removal can hold what the removed device wrote after its cutoff, and then nobody accepts it any more. So a delete may rely only on snapshots from the epoch of the last removal or later. The engine's check takes the snapshots from its caller and doesn't look at this yet.
- **Chunks** go in two steps: a plan names the candidates, and they are deleted *(30 days)* later if nothing refers to them by then. Devices that still need one store it again. Without a complete inventory nothing is deleted.
- A delete that a retention lock refuses is final and not an error.
