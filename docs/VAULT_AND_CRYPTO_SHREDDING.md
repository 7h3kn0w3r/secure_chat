# Vault Design & Crypto-Shredding

Secure Chat implements **two data layers** (`journal_0.bin`, `journal_1.bin`) controlled by **three password paths** (A, B, C) inside a fixed **1 MiB** (`1,048,576`-byte) CSPRNG-filled container (`vault.bin`).

## Storage Layout (`vault.bin`)

Confirmed directly in `VaultHeader.kt` and `DualVaultEngine.kt`:

| Offset (bytes) | Size (bytes) | Field | Details |
|---:|---:|---|---|
| `0` | `4` | `MAGIC` | `"SCV1"` |
| `4` | `2` | `VERSION` | Big-endian `u16` = `1` |
| `6` | `8` | `containerSize` | Big-endian `u64` (`1,048,576`) |
| `14` | `76` | Slot 0 (Password A) | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_A, slotMk_0)(48)` |
| `90` | `76` | Slot 1 (Password B) | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_B, slotMk_1)(48)` |
| `166` | `90` | Header padding | CSPRNG bytes |
| `512` | `92` | Wrapped Bundle 0 | `nonce(12) \|\| AES-GCM(slotMk_0, jmk_0(32) \|\| seed_0(32), "slot0-bundle/v1")` |
| `1024` | `92` | Wrapped Bundle 1 | `nonce(12) \|\| AES-GCM(slotMk_1, jmk_1(32) \|\| seed_1(32), "slot1-bundle/v1")` |
| `1536` | `108` | Critical Slot 2 (Password C) | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_C, jmk_1(32) \|\| seed_1(32), "SCV1-CRITICAL-SLOT2")` |

Both journal files are pre-filled to at least `128 KiB` (`DUMMY_JOURNAL_SIZE`) with CSPRNG bytes.

## Password Behaviors
- **Password A (Slot 0):** Opens Layer A (`journal_0.bin` + Identity A). Resets `failed_unlock_attempts = 0`.
- **Password B (Slot 1):** Opens Layer B (`journal_1.bin` + Identity B) **without** destroying Layer A. Resets `failed_unlock_attempts = 0`.
- **Password C (Slot 2):** Calls `shredSlotOnlyLocked(0)` to destroy Layer A, then opens the **same** Layer B (`journal_1.bin`). If wiping or opening fails, returns `UnlockOutcome.Failed("Invalid passphrase")` so failure is indistinguishable from a wrong password.
- **Wrong Password:** Increments `failed_unlock_attempts` when `wipe_on_wrong_enabled = true`. When `attempts >= wipe_wrong_threshold`, attempts `shredSlotOnlyLocked(0)`. On failure, leaves the counter `>= threshold` so the **next** wrong attempt retries the wipe immediately.

## Destruction Routines
- **`shredSlotOnlyLocked(slot)` (`DualVaultEngine.kt`):** Attempts **all** targets even if one throws:
  1. `VaultHeader.shredSlot(vaultFile, slot)` — overwrites the 76-byte header slot with CSPRNG bytes + `fd.sync()`.
  2. `overwriteRandomVaultRegion(512 + slot * 512, 92)` — overwrites the wrapped bundle + `fd.sync()`.
  3. `fillWithCsprng(journalFile(slot), maxOf(length, 128 KiB))` — overwrites the entire journal + `fd.sync()`.
  - Throws `IllegalStateException` if any target failed, preserving suppressed causes.
- **`resetAllVaults()` (`DualVaultEngine.kt`):** Overwrites both journals (≥128 KiB each) and the entire `vault.bin` container (≥1 MiB) with CSPRNG bytes before unlinking (or truncating to 0 on delete failure), and resets `failed_unlock_attempts = 0`.
- **`cryptoShred()` (`AeadJournal.kt`):** Zeroizes in-memory `masterKey` and `prevSnapshotDigest`, marks closed, overwrites the full journal file with CSPRNG bytes, and calls `fd.sync()`.

## Flash Storage & Memory Limitations
- **Cryptographic erasure** destroys the keys required to decrypt stored ciphertext.
- **Logical overwriting** replaces the current filesystem-mapped blocks, **not** necessarily prior physical flash pages.
- **File deletion** only removes directory entries.
- **Physical deletion is NOT guaranteed** on Android flash storage (wear leveling, FTL, CoW filesystems, OS caches, backups).
- **In-memory erasure** via `zeroize()` is best-effort only; immutable JVM/Dart strings and GC copies cannot be guaranteed cleared.
