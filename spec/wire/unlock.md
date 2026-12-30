# Ways to unlock a vault

A user who has none of their devices at hand can still get in, with a synced passkey or a saved recovery key. This file defines what is stored for that. The record is [`UnlockRecord`](unlock.proto).

## The idea

- The vault's data is stored **once**, encrypted. Each epoch's key is wrapped for every member (see [membership epochs](sync-records.md#membership-epochs)).
- A way to unlock is a **member like any other**, with the role `user_recovery` and key pairs of its own. So it has its own wrap in every epoch.
- Its private keys are stored too, sealed under a **secret that only the user has**. That is the object defined here. The store holds it and can't open it.

From this follows:

| Event | What happens |
|---|---|
| The user loses a passkey, a recovery key or a device | Every other way in still works. The lost one can be removed without touching the others |
| A key may have leaked | A new epoch gets a new key, wrapped for all members. That needs the public keys only, so nobody has to enter a secret again |
| The secret of one way in may have leaked | Remove that member, which also replaces the vault's key, and delete its object |
| A new algorithm is needed | The new way in is a new member under a new profile. The data isn't stored a second time |

## The secret

The secret is 32 bytes with at least 128 bits of entropy. A passkey gives one through its PRF extension. A recovery key encodes one, as [recovery keys as text](../profiles/recovery-key.md) says. How a passkey's output is turned into these 32 bytes isn't defined yet.

A password is too weak for this and must not be used. It would need a slow derivation with its own parameters in the object, which would be a new version of this format.

## The object

`keyed_id` is the profile's keyed name with the secret as its key and an empty input.

| Part | Value |
|---|---|
| Route | The first 16 bytes of `keyed_id("unlock route")` |
| Key in the store | `k1/u/<route>`, see [object keys](../layout/object-keys.md) |
| Sealing key | `keyed_id("unlock key")` |
| Header, 8 bytes | `KRUL`, version `1`, one zero byte, the profile number, one zero byte |
| Associated data | `Krypton sync unlock v1`, one zero byte, the header, the exact key in the store |
| Object | The header, then the record sealed with the profile's sealing |

- The object is at most 16 KiB.
- It has no signature. Whoever knows the secret may write it, and nobody else can make one that opens.
- It stands outside the vault's own path, because whoever looks for it knows only the secret. The store learns that somebody has a way to unlock, not which vault it belongs to. Whoever watches the requests can still guess that from their timing.
- The secret, the sealing key and the opened record exist in memory only.

## The record

- `locator` says which vault it is and where it is stored. Its scope has the fixed epoch `1`.
- `anchor_epoch` and `anchor_digest` name the epoch that added this member. The digest is of that epoch's exact envelope. **Whoever unlocks trusts this epoch and nothing earlier.** Without it, the store could answer with an invented vault.
- `device_id`, `principal_id` and the two private keys are the member itself.

The record holds no key of the vault. It stays valid for as long as the member belongs to the vault, however often the vault's key changes.

## Adding one

1. Generate the member's identity.
2. Seal epoch `n + 1`, which adds it with its `unlock_route`. The record needs this envelope's digest.
3. Seal the object with `n + 1` as its anchor.
4. Note the route in the journal as one to delete.
5. Store the object. It may replace an earlier attempt.
6. Store the epoch, only after the object is stored. The other way round, the vault could have a way in that nobody can use.
7. If another device took epoch `n + 1`, read that epoch, then start again from step 2 with the same identity and secret.

When the latest epoch is known and no change is waiting, each noted route is compared with the members' `unlock_route`. If a member has it, the note is dropped. If none has it, the object is deleted and then the note. So an attempt that was interrupted leaves nothing behind.

## Removing one

Removing the member replaces the vault's key like any other removal. The device that does it notes the route first and deletes the object afterwards. If the delete never happens, the object opens a member that no longer belongs to the vault: it reads what was written before the removal and nothing newer.

## Getting in

1. Derive the route from the secret and get the object. If there is none, the secret fits no vault (`auth.denied`).
2. Open the object, then read the epochs from the anchor back to the first one, as [sync procedure](sync-procedure.md#joining) says.
3. Read the later epochs. Each one is judged like on any other device.
4. Seal the next epoch as the recovery member, with the reason `recover`. It adds the new device as an owner of the same principal and changes nothing else.
5. If another device took that epoch, go back to step 3.
6. The new device goes on with its own keys. The recovery member's private keys are cleared.

The other devices then report that somebody got in this way. If that wasn't the user, removing the new device and the way in locks both out.
