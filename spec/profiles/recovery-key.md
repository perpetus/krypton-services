# Recovery keys as text

A recovery key is the [secret](../wire/unlock.md#the-secret) of one way to unlock a vault, written so that a person can print it, keep it and type it in again. This is version `1`.

## Format

The key is 35 bytes:

| Bytes | Content |
|---|---|
| 1 | Version, `1` |
| 32 | The secret, from the system's random source |
| 2 | The first two bytes of SHA-256 over `Krypton recovery key v1`, one zero byte, the version and the secret |

They are written as one number, highest bit first, in 56 letters of five bits each. The alphabet is `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. It leaves out I, L, O and U. The text has 14 groups of four letters with `-` between them.

Sample, for the secret `03 0a 11 18 …` (each byte is seven more than the one before, modulo 256):

```
041G-M48R-3WK2-TD1V-894N-0NTY-CNP7-6YM1-H27S-D7D4-NESB-KG67-SVAX-RG58
```

## Reading

- Lower case counts as upper case. `O` counts as `0`, and `I` and `L` count as `1`.
- White space, `-` and the longer dashes U+2010 to U+2015 are skipped wherever they are.
- Anything else, another length, another version or a wrong check means that the key was **mistyped**. A program says so before it opens the data.
- A key that reads well and opens nothing belongs to **other data**, or was replaced.

The check finds 65,535 of 65,536 mistakes. It protects nothing: whoever has the secret can make the check.

## Handling

- The text gives access to everything in the vault. It appears only where the user asked for it, and it is never written to a log, a crash report or the journal.
- A program shows it once. Until the user says that it is saved, the previous recovery key keeps working. After that, the previous one is [removed](../wire/unlock.md#removing-one).
- A copy in the clipboard is marked as confidential, so that clipboard histories and synced clipboards leave it out.
- A vault is told apart from one that nobody can recover: if a recovery key was made and never confirmed, the program says so and offers a new one.
