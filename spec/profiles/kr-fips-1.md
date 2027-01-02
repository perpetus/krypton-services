# Crypto profile `kr-fips-1`

The v1 vault default (ADR-04), profile number `2` in the [envelope](../wire/envelope.md). This file fixes every construction. Once a release has written data with it, a change to any of them is a new profile. The crate trait is `kr_crypto::profile::Profile`.

Text in `code` is ASCII. `‖` joins bytes. `\0` is one zero byte. Integers are unsigned big-endian. `HKDF(ikm, salt, info, L)` is extract then expand with SHA-256 (RFC 5869). An empty salt is the RFC's zero-filled default.

## Library

AWS-LC does every cryptographic operation, through `aws-lc-rs` 1.20.0. Our code only joins its operations as this file says.

- **Randomness.** Nonces, ephemeral keys and new key pairs come from AWS-LC's own random source. `fips1::SystemEntropy` offers the same source for the engine's `Entropy`.
- **Certified builds.** The crate feature `fips` switches to the AWS-LC module that NIST validated under FIPS 140-3 (certificates 5595 and 5596, active when checked on 2026-12-30). The normal build shares its code but isn't covered by those certificates, and neither are the constructions in this file. Both builds write the same format. AWS-LC does not count `sign_digest` or `verify_digest` as approved services in FIPS mode.

## Primitives

| Use | Construction |
|---|---|
| Digest | SHA-256 |
| Keyed name | HMAC-SHA-256 |
| Key derivation | HKDF-SHA-256 |
| Object sealing | AES-256-GCM, 96-bit nonce, 128-bit tag |
| Signatures | ECDSA P-256 with SHA-256 |
| Key wrap | HPKE base mode with the hybrid KEM MLKEM768-P256 `0x0050`, HKDF-SHA256 `0x0001`, AES-256-GCM `0x0002` |

**Quantum computers.** A stored key wrap can be copied today and attacked years later, so the wrap is hybrid: it holds as long as either ML-KEM-768 or P-256 does. AES-256, SHA-256, HMAC and HKDF aren't known to be broken by such a computer. Signatures stay classical. Forging one needs that computer at the time of the forgery, so a later profile can replace them in time. ML-DSA-65 would add 3,309 bytes to every object, against 64 today.

## Keys and names

- **Keyed name.** `HMAC(key, u64(len(domain)) ‖ domain ‖ input)`. The length prefix keeps two domains from meeting.
- **Collection key.** `HKDF(epoch key, vault_id, "Krypton sync kr-fips-1 collection key\0" ‖ collection_id, 32)`.
- **Object key.** `HKDF(collection key, empty, "Krypton sync kr-fips-1 object key\0" ‖ kind ‖ object_id, 32)`. `kind` is the envelope's kind byte. `object_id` is the object's full ASCII protocol key.
- **Epoch commitment.** `HKDF(epoch key, vault_id, "Krypton sync kr-fips-1 epoch commitment\0" ‖ scope, 32)`. `scope` is what the envelope binds from `tenant_id` to `epoch`. Two keys with the same commitment would be a collision in HMAC-SHA-256. It is compared in constant time.
- **P-256 public keys.** 65 bytes, uncompressed SEC1: `04 ‖ X ‖ Y`. Reject every other length and form, the point at infinity and any point off the curve.
- **Signing key.** AWS-LC generates it. Its private form is the 32-byte scalar, its public form a P-256 public key.
- **Key wrap key.** AWS-LC generates both halves.
  - Public, 1,249 bytes: `ML-KEM-768 encapsulation key (1184) ‖ P-256 public key (65)`. Reject an encapsulation key that fails the FIPS 203 check.
  - Private, 2,432 bytes: `ML-KEM-768 decapsulation key (2400) ‖ P-256 scalar (32)`. The decapsulation key is FIPS 203's expanded form, which holds the encapsulation key at bytes 1152 to 2335.
- **Private forms** exist only for sealed storage: the host's key store, or recovery material sealed under a passkey's or recovery key's secret.
- **Host-held signing keys** sign a SHA-256 digest and return 64 bytes. The profile makes the result low-S and verifies it against the stated public key before using it.

## Signatures

- The message is the concatenation of the given slices, hashed as a stream.
- A signature is `r ‖ s`, 32 bytes each, with AWS-LC's random nonce. Two signatures of one message differ, so an object is signed once and stored.
- `s` must be at most half the group order. Signers normalise, and **verifiers reject a high `s`**. Otherwise anyone who can write to the store could publish a second valid envelope with a different digest.

## Sealing

- The sealed body is `nonce ‖ ciphertext ‖ tag`, so sealing adds 28 bytes.
- AWS-LC draws the 12-byte nonce at random inside the sealing call. The object key belongs to one protocol key, so only a device head reuses a key, once per publication. A device publishes far fewer than 2^32 heads in one epoch.
- An opener rejects a body shorter than 28 bytes. It returns plaintext only after the tag verifies.
- A sealed object is stored before upload, and a retry sends those same bytes.

## Key wrap

The wrap is a single-shot HPKE base-mode seal (RFC 9180) with the hybrid KEM of `draft-irtf-cfrg-concrete-hybrid-kems-04` §4.1, as `draft-ietf-hpke-pq-05` uses it. Both are drafts. This file is the authority for our format, whatever a later revision or RFC says.

1. **Encapsulate** to the recipient's two keys with a fresh P-256 key pair:
   - `ct_pq` (1088) and `ss_pq` (32) from ML-KEM-768;
   - `ct_t` (65), the ephemeral P-256 public key, and `ss_t` (32), the X coordinate of the ECDH result.
2. **Combine:** `shared_secret = SHA3-256(ss_pq ‖ ss_t ‖ ct_t ‖ recipient P-256 public key ‖ "MLKEM768-P256")`.
3. **Schedule:** RFC 9180 §5.1 `KeySchedule` in mode `0x00` with an empty `psk` and `psk_id`, `suite_id = "HPKE" ‖ 0x0050 ‖ 0x0001 ‖ 0x0002` and `info = "Krypton sync kr-fips-1 key wrap\0"`. It gives a 32-byte key and a 12-byte base nonce. Sequence 0 uses the base nonce itself.
4. **Seal** the 32-byte secret with AES-256-GCM and the caller's associated data.

- The wrap is `ct_pq ‖ ct_t ‖ ciphertext ‖ tag`: 1088 + 65 + 32 + 16 = 1,201 bytes. An unwrapper rejects any other length.
- ML-KEM answers a changed ciphertext with a random-looking secret instead of an error. The tag then fails, so unwrapping still answers no.

## Failure rules

- Bad keys report `crypto.key`, bad sizes from our own caller `crypto.input`, and a failing random source, library or host key `crypto.unavailable`. Verification, opening and unwrapping answer only yes or no.
- Secrets that our own code holds are cleared after use. Copies that the library keeps for a call aren't always. That is accepted: whoever can read this process's memory also finds the live keys.

## Checks

- `spec/vectors/kr-fips-1.txt` holds this profile's vectors. An independent Rust implementation wrote the digest, name, derivation, signature and sealing values before the move to AWS-LC, so they also compare the two libraries. The epoch commitment comes from Python's `hmac`.
- The primitives and the wrap are checked against RFC 4231, RFC 5869, the GCM reference values, RFC 9180's key schedule and the drafts' MLKEM768-P256 vectors.
- `spec/vectors/records.txt` holds one plain record of each kind, and `spec/vectors/vault-2.txt` a whole stored vault with the secret that unlocks it. From the first release with sync on, neither file is ever written again: every later version has to read them. `vault-1.txt` held membership without a commitment. No release used that, and the file is gone.
- A second reader was written in another language, with another Protobuf library and another cryptographic library, and shares no code with this project (2026-12-30). From the secret in `vault-1.txt`, the format before the commitment, it opened every epoch, checked every signature and got the same data. Its author also wrote the first reader, so it finds mistakes in the code rather than in the design.
- No independent review has been done yet, and one is required before the profile protects real data.
