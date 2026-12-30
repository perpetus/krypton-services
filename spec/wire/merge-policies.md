# Merge policies v1

How a collection's operations turn into its state. The schemas are in [merge-policies.proto](merge-policies.proto). Stamps are defined in [sync records](sync-records.md#segments).

A policy gives the same state for the same set of operations, whatever order they arrive in. It never looks at a wall clock. The caller applies each operation once.

| Policy | Number | Version |
|---|---:|---:|
| `lww-map/1` | 1 | 1 |
| `ordered-tree/1` | 2 | 1 |

A device that doesn't know an operation's kind stops reading that log and keeps what it has (`proto.unsupported`). Operations on collections that it doesn't sync are skipped.

An entity ID stands for one entity for ever. After a delete, a replacement needs a new ID.

## States

A state lists every author once, in ascending order of the IDs. Stamps in it name their author by the place in that list, counted from 0. The list has at most 65,536 entries.

## `lww-map/1`

Entities with numbered fields. Each field keeps the write with the greatest stamp.

| Kind | Name | Payload | Effect |
|---:|---|---|---|
| 1 | Create | Empty | The entity exists. Nothing changes if it already does, so devices can share well-known IDs |
| 2 | Set | `LwwField` | The field has this value, which can be empty |
| 3 | Clear | `LwwField` without a value | The field has no value |
| 4 | Delete | Empty | The entity is gone for ever, and with it every edit made at the same time |

- Setting or clearing a field of an entity that doesn't exist does nothing. An author creates an entity first, and a reader applies what an operation depends on before it.
- The state keeps a cleared field with its stamp, so an older write can't bring its value back.
- The state keeps the IDs of deleted entities, 16 bytes each and nothing more. An ID can't be both live and deleted.

## `ordered-tree/1`

Nodes with a parent and an order.

| Kind | Name | Payload |
|---:|---|---|
| 1 | Create | `TreeLocation` |
| 2 | Move | `TreeLocation` |
| 3 | Delete | Empty |

- **Replay.** The state is what results from applying all operations in the order of their stamps. When one arrives late, take back the ones after it, apply it, and apply them again.
- **Create** does nothing if the node existed before, deleted or not. **Move** does nothing unless the node is live. **Delete** always counts, also for a node that isn't there yet.
- **Cycles.** A move that would put a node below itself does nothing. A create that would do so puts the node into the recovered branch.
- **Recovered branch.** A live node whose parent is deleted or missing shows up there. Nothing is lost, and a later move brings it back.
- **Order.** Siblings are ordered by position, then stamp, then ID.

**Positions** are fractions, written as 1 to 64 digits in base 65,536 with a last digit that isn't 0. They compare digit by digit. A new position between two others takes the middle of the first gap. At an open end it goes at most 256 further than its neighbour, so that many inserts at one end don't make positions longer. When 64 digits aren't enough, the insert fails (`feature.position_exhausted`).

**The state is the whole history**, at most 1,048,576 operations in the order of their stamps. An operation that was made at the same time as a snapshot can still arrive and belong in the middle, so dropping history could make devices differ. ADR-18 defines how it can be shortened safely. That isn't built yet.
