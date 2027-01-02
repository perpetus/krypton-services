# What the browser keeps in a vault

Version 1 of the browser's collections. All of them use the policy [`lww-map/1`](../wire/merge-policies.md). A collection's id is its name in ASCII, filled up with zero bytes to 16.

| Collection | One entity is |
|---|---|
| `settings` | A group of settings |
| `spaces` | A Space |
| `essentials` | An Essential |
| `devices` | A device's name |

## Common rules

- **Entities.** An entity that all devices have from the start has a small number as its id, written as a big-endian 128-bit value. Every other id is random, and its first eight bytes are never all zero.
- **Values** are text in UTF-8. Numbers are decimal, without a sign or leading zeros. Yes is `1` and no is `0`.
- **A value has at most 16 KiB.** A longer one stays on its device, and the entity's other fields still sync.
- **Field 1 is the position** in lists. It is an [ordered tree's position](../wire/merge-policies.md): 1 to 64 digits of 2 bytes each, big-endian, and the last one isn't zero. If nothing fits between two positions or behind the last one, the device gives the list new positions. Entities without one come last. Equal positions are ordered by entity id.
- **Unknown fields and entities stay untouched.** A device neither shows nor deletes them.
- **Received values aren't trusted.** The browser checks each one like a value from its own preferences file, and keeps its own where the new one isn't valid.
- Numbers of collections, entities and fields are never used again for something else.

## `settings`

Entity `1` holds what counts on all devices. The entities `2`, `3` and `4` hold what counts on Windows, macOS and Linux only, because it depends on what the system offers. A device reads and writes entity `1` and its own system's. It writes a setting even if the user never changed it. That way, everyone can tell a setting that a device doesn't know from one at its default.

Values with **bits** are the masked bits of a persistent flag set in the browser's interface contract, as one number. Bits that only make sense together form one setting.

**Entity 1, all devices**

| Field | Setting | Value |
|---|---|---|
| 10 | Layout: where tabs and toolbar are | Bits 3, 4, 5, 9, 10, 11, 22 of the layout flags |
| 11 | Side of the sidebar | Bit 0 |
| 12 | Place of the address | Bits 12, 13 |
| 13 | What compact mode hides | Bits 7, 8, 15, 24 |
| 14 | Frame and margins of the page | Bits 14, 23, 25 |
| 15 | Swipe between Spaces | Bit 16 |
| 16 | Middle click puts pinned tabs to sleep | Bit 17 |
| 17 | Links from other apps open in the main window | Bit 18 |
| 18 | No peek with Shift and click | Bit 19 |
| 19 | No peek for links to other sites | Bit 20 |
| 20 | Top bar in the color of the page | Bit 26 |
| 21 | New tabs at the end | Bit 27 |
| 30 | Light or dark | 0 to 2 |
| 31 | Icon set | 0 to 4 |
| 32 | Corners | 0 to 3 |
| 33 | Row height | 0 to 2 |
| 34 | Reduced motion | 0 to 2 |
| 35 | Speed of animations | 0 to 2 |
| 36 | Size of the interface font | 0, or 11 to 20 |
| 37 | Tab previews without images | Bit 0 of the appearance flags |
| 38 | Tab previews without memory use | Bit 1 |
| 39 | Style of the search bar | Bits 2, 3, 4 |
| 40 | New tabs open a page | Bit 5 |
| 41 | Tab switcher shows awake tabs only | Bit 6 |
| 42 | Sleeping tabs in full color | Bit 7 |
| 43 | No shadows | Bit 8 |
| 44 | No glow around the address | Bit 11 |
| 50 | When inactive tabs are archived | 0 to 4 |
| 51 | Whole addresses over split pages | 0 or 1 |

**Entities 2 to 4, one system each**

| Field | Setting | Value |
|---|---|---|
| 10 | Material of the window | 0 to 3 |
| 11 | Material of menus | 0 to 4 |
| 12 | Liquid glass | 0 to 2 |
| 13 | Interface font | Family name, or empty |
| 14 | Opacity of the interface | 0, or 30 to 100 |
| 15 | No system-wide shortcut for the quick window | Bit 21 of the layout flags |
| 16 | Shortcuts as symbols | Bit 13 of the appearance flags |

**Not synced, on purpose:** whether the sidebar is collapsed or compact mode is on right now, widths and window sizes, permission to read an inbox or to use a local model (each device asks for itself), keyboard shortcuts, the look and own themes, and which interface runs.

## `spaces`

Entity `1` is the first Space. Every browser has it from the start and nobody can delete it, so all devices share it.

| Field | Content |
|---|---|
| 1 | Position |
| 2 | Name, never empty |
| 3 | Icon, as its glyph or name. May be empty |
| 4 | Color as a number, `0` for none |
| 5 | Theme as JSON, the way the browser's preferences keep it. Missing if the Space has none |

A Space's profile, container and tabs belong to one device and stay there. If a Space is deleted elsewhere, its tabs on this device are kept and move to the first Space. A browser that can't move them right now keeps showing the Space. It stays deleted for everybody else, and what the browser does with it doesn't sync.

## `essentials`

| Field | Content |
|---|---|
| 1 | Position |
| 2 | Address that the Essential was added with. Only `http` and `https` are taken over |
| 3 | Own title. Missing if the page's title is shown |

The page that an Essential shows right now stays on its device. A new address doesn't move an Essential that is already open.

## `devices`

The entity is the first half of the device's id. Who belongs to the vault is decided by the [members](../wire/sync-records.md#membership-epochs), never by this list.

| Field | Content |
|---|---|
| 2 | Name, at most 64 letters without control characters |
| 3 | System: `windows`, `macos` or `linux` |

## Joining

A device that turns sync on brings its own data. For every kind on its own:

1. Entities with a small number are the same entity.
2. A Space whose name, or an Essential whose address, is already in the vault is taken to be that entity. Each entity is matched once.
3. An Essential that is still unmatched is taken to be the one of the same site (scheme, host and port), if the device and the vault each have exactly one unmatched Essential of that site.
4. Everything else that the device has is added to the end.
5. Where both have a value, the vault's counts. Where only one has it, that one counts.

So nothing is deleted, and nothing is there twice. The device waits until it has read everything that the vault is known to hold.
