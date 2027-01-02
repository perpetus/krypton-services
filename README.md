# Krypton Services

The sync engine of the [Krypton browser](https://krypton.run). It keeps settings, Spaces and Essentials the same on a user's devices.

There is no Krypton account and no server. Sync works through a folder that the user picks, for example one in a cloud drive. Everything is encrypted on the device before it is written there.

## State

**This isn't in a Krypton release yet, and nobody independent has reviewed the cryptography.** Don't use it for data that you can't afford to lose or expose. If you find a weakness, please report it privately under **Security** on this repository's page.

Known gaps:

- Another device joins by typing the recovery key. Pairing two devices and passkeys aren't defined yet.
- It runs on Windows and, outside the browser so far, on Linux. It builds for Windows on ARM and hasn't run there. macOS is untested.
- Real cloud folders, network shares and power loss are untested.
- If two devices change who belongs to the vault at the same moment through a cloud drive, they can drift apart, and one has to join again.
- Whoever may write to a vault can put wrong values into a snapshot, and nothing shows that it was them. Members are the user's own devices, so this matters once vaults are shared.
- A member that may change members can block further changes with a signed epoch that isn't valid, until its file is deleted.
- The audit chain is written down and implemented, but no client uses it yet.
- Old data in the folder isn't cleaned up yet.

## How it works

- Every device writes only to its own log, so no device overwrites another's work.
- The data is stored once. Its key is locked separately for each device and for each way to get back in, such as a recovery key. Removing one of them replaces the key.
- Keys are exchanged with ML-KEM-768 and P-256 together. Data is sealed with AES-256-GCM and signed with P-256. All of it comes from [AWS-LC](https://github.com/aws/aws-lc).
- The folder isn't trusted. It can lose or withhold data, but not change it without being noticed.

## Layout

| Path | Contents |
|---|---|
| `spec` | The formats and rules, with frozen samples in `spec/vectors` |
| `crates/kr-proto` | Envelope, object names, encoding, error codes and events |
| `crates/kr-crypto` | Keys, sealing and ways to unlock |
| `crates/kr-engine` | Logs, members, snapshots and the audit chain |
| `crates/kr-features` | How edits from several devices are merged |
| `crates/kr-client` | One device. It decides what to store and fetch, and its host does it |
| `crates/adapters/store-folder` | Keeps the encrypted objects in a folder |
| `crates/kr-browser` | What Krypton syncs, and recovery keys as text |
| `crates/krypton-sync` | The library that the browser loads, with a C interface |
| `tools` | Builds that library |

The specification and some comments mention numbers of a design document that isn't published, such as ADR-17 or RFC 0001. **T0** means a store that can only write, read and delete objects. **T1** can also create an object only if it doesn't exist.

## Building

Needs Rust, which `rust-toolchain.toml` selects, and a C compiler with CMake for AWS-LC.

```sh
cargo test --locked
```

On Windows, with Visual Studio's C++ tools and LLVM, this builds `krypton_sync.dll` and checks it from a small C++ program:

```sh
python tools/build-sync-module.py
```

## License

GPL-3.0, see [LICENSE](LICENSE). Some test values in `crates/kr-crypto` come from the IETF documents and NIST samples that are named beside them.
