# Secure Chat — Post-Renewal Complete Documentation

**Edition:** 3-Password Hidden Vault + Direct LAN/Wi-Fi Relay (Tor Skipped)  
**Date:** 2026-12-01  
**Release APK:** `release/app-release.apk` (`55,389,732` bytes / `52.82 MB`)  
**Release APK SHA-256:** `C52D18BF4C6C77C90621B24B3C2B52203975C2E5131B63396E9BC397FBA266B0`  
**Audit Status:** Single-maintainer & automated-test verified; **no component is independently audited**.

---

## 1. What Changed in This Renewal

The project started as a Tor-only, two-slot encrypted Android messenger prototype (`2026-11-16` baseline) and was renewed per owner requirements into a practical, runnable, end-to-end release build:

| Area | Original Baseline (`2026-11-16`) | Renewed Release (`2026-12-01`) |
|---|---|---|
| **Network Transport** | Embedded `tor-android` daemon (`:tor` process) + `.onion` relay (ADR-002) | **Skipped Tor → Direct HTTP/HTTPS Relay** (`DirectTransport.kt`, `DIRECT_LAN_MODE`), default `http://192.168.1.7:8080` for immediate Wi-Fi/LAN testing with friends + USB `adb reverse` (`127.0.0.1:8080`) |
| **Vault Passwords** | 2 passwords (Slot 0 Primary, Slot 1 Decoy — not wired in UI) | **3-Password Vault (`DualVaultEngine.kt`)**: Password A (Real Layer A), Password B (Normal Fake Layer B keeping A intact), and **Critical Password C** (opens Layer B and attempts to crypto-shred Layer A) |
| **AEAD Journal** | Bug in `AeadJournal.kt` (`writeHeader`/`readAndVerifyRegionId` passed 32B `head` as plaintext instead of empty plaintext, breaking `openExisting`) | **Fixed** to match `aead-journal-design.md` Section 3 (64-byte header + 16-byte GCM tag), verified by `openExisting_validMasterKeyReopens_and_wrongKeyRejected` |
| **Session E2EE** | `SignalProtocolAdapter.kt` used random per-call salt that prevented peer decryption | **BouncyCastle `1.87` sender-ephemeral X25519 + HKDF-SHA256 + AES-256-GCM** with distinct deterministic X25519 identities for Layer A vs Layer B |
| **Flutter UI & Bridge** | Skeleton Dart UI with `Future.delayed` mock and unimplemented `MethodChannel` | **Fully Wired** `MethodChannel("chat.secure.messenger/native")`: 3-Password setup/unlock, pre-seeded fake chats, Live Wi-Fi Friends directory (`/api/v1/peers`), `DisplayName`, quick lock/switch, and active-layer shred |

---

## 2. System Architecture & Security Boundary (ADR-001)

```
┌────────────────────────────────────────────────────────────────────┐
│               Flutter UI Layer (Dart Only — ADR-001)               │
│  apps/mobile/lib/ui/unlock_screen.dart   (3-Pass Setup / Unlock)   │
│  apps/mobile/lib/ui/chat_screen.dart     (Layer A/B Chat, Friends) │
│  apps/mobile/lib/bridge/messenger_bridge.g.dart                    │
└───────────────────────────────┬────────────────────────────────────┘
                                │ MethodChannel ("chat.secure.messenger/native")
                                │ Display strings & public fingerprints ONLY
┌───────────────────────────────▼────────────────────────────────────┐
│                    Kotlin Native Core (Android)                    │
│  MainActivity.kt (FLAG_SECURE + MethodChannel router)              │
│  MessengerBridgeImpl.kt                                            │
│  ├─ DualVaultEngine.kt       (3-Slot Argon2id + Critical Shred)    │
│  ├─ SignalProtocolAdapter.kt (sender-ephemeral X25519 + AES-GCM) │
│  ├─ DirectTransport.kt       (HttpURLConnection HTTP/HTTPS)        │
│  └─ :journal module          (VaultHeader.kt + AeadJournal.kt)     │
└───────────────────────────────┬────────────────────────────────────┘
                                │ HTTP JSON (/health, /api/v1/prekeys,
                                │            /api/v1/peers, /api/v1/messages)
┌───────────────────────────────▼────────────────────────────────────┐
│                Go Relay Server (backend/server.exe)                │
│  Transient in-memory relay + per-identity token-bucket rate limit  │
│  Stores & relays BASE64 CIPHERTEXT ONLY (zero decryption capability)│
└────────────────────────────────────────────────────────────────────┘
```

### Binding ADR-001 Rule
- Dart **never** imports `dart:io`, sockets, `http`/`dio`, `sqflite`, or cryptographic packages.
- All key material, Argon2id derivation, X25519 ECDH, AEAD journal disk I/O, and network calls live strictly in Kotlin.
- Verified automatically by `python ci/enforce-boundary.py`.

---

## 3. The 3-Password Vault Architecture (`DualVaultEngine.kt`)

### 3.1 How Each Password Behaves

| Password | Target Layer | Behavior on Unlock | Impact on Layer A |
|---|---|---|---|
| **Password 1 (Primary A)** | **Layer A** (`Slot 0`, `journal_0.bin`, Identity A) | Opens real private chats & real X25519 identity | Intact |
| **Password 2 (Normal Fake B)** | **Layer B** (`Slot 1`, `journal_1.bin`, Identity B) | Opens fake/cover chats & decoy X25519 identity cleanly | **Preserved** — you can lock & return to Layer A later |
| **Password 3 (Critical / Panic C)** | **Layer B** (`Slot 2` → opens `journal_1.bin`, Identity B) | Opens the **same** Layer B fake chats seamlessly | **Crypto-shred attempted** before Layer B returns; physical erasure is not guaranteed on flash storage. |
| *Wrong / Typo Password* | *None* | Returns `"Invalid passphrase"` (`NoMatch`) | Preserved by default (optional N-attempt auto-wipe configurable in Setup/Settings) |

### 3.2 Container Binary Layout (`vault.bin` — Fixed 1,048,576 Bytes / 1 MiB)

When `setupVault` runs, Kotlin pre-fills `vault.bin` (1 MiB) and **both** `journal_0.bin` (128 KiB+) and `journal_1.bin` (128 KiB+) with OS CSPRNG random bytes first:

```
vault.bin (1 MiB, OS-CSPRNG filled everywhere unused):
├─ [   0 ..  255]  VaultHeader: "SCV1" + ver(1) + size + Slot 0 (76B) + Slot 1 (76B) + padding
├─ [ 512 ..  603]  Slot 0 Wrapped Bundle (92B): nonce(12) + AES-GCM(slot0MK, [journal0MK || seed0])
├─ [1024 .. 1115]  Slot 1 Wrapped Bundle (92B): nonce(12) + AES-GCM(slot1MK, [journal1MK || seed1])
├─ [1536 .. 1643]  Critical Slot 2 (108B): salt(16) + nonce(12) + AES-GCM(KEK_crit, [journal1MK || seed1])
└─ [1644 .. 1MB ]  CSPRNG random padding
```

- **Slot 0 & Slot 1** use `VaultHeader.ARGON2_MEMORY_KIB = 65_536` (64 MiB), `t = 3`, `p = 1`, `AAD = "SCV1" || slot_u16 || ver_u16`.
- **Critical Slot 2** uses identical Argon2id parameters (`64 MiB`, `t = 3`, `p = 1`), `AAD = "SCV1-CRITICAL-SLOT2"`, wrapping a copy of `[journal1MK || seed1]` independently of Slot 1.
- **Unprovisioned / Shredded Slots:** Indistinguishable random bytes matching full container entropy.

### 3.3 What Happens Inside `shredSlotOnlyLocked(0)` When Critical Password C Is Entered
1. If active, crypto-shreds the open journal key, destroys the app-owned X25519 private-key buffer, and clears active references.
2. Calls `VaultHeader.shredSlot(vaultFile, 0)` → overwrites bytes `14..89` with 76 OS-CSPRNG bytes + `fsync()`.
3. Overwrites `vault.bin` bytes `512..603` (Slot 0 key wrap) with 92 OS-CSPRNG bytes + `fsync()`.
4. Overwrites the entire length of `journal_0.bin` (`max(length, 128 KiB)`) with OS-CSPRNG bytes + `fsync()`.
5. Opens `journal_1.bin` (Layer B) using the unwrapped `[journal1MK || seed1]` and loads `SignalProtocolAdapter(seed1)`.
6. **Zero plaintext breadcrumb** (`"layerA_wiped = true"`) is ever written anywhere. Even inspecting `SharedPreferences` or Layer B's Settings UI reveals nothing about Layer A or Password C.

---

## 4. Cryptographic Specification

| Function | Algorithm / Construction | Library | Implementation File |
|---|---|---|---|
| Password KDF | `Argon2id` (`m=64 MiB, t=3, p=1`, 16B random salt) | `org.bouncycastle:bcprov-jdk18on:1.87` | `VaultHeader.kt`, `DualVaultEngine.kt` |
| Journal Record Key & Nonce | `HKDF-SHA256(MK, regionId, "sc-journal/..." \|\| seq \|\| type)` | JCA `HmacSHA256` | `AeadJournal.kt`, `CryptoPrimitives.kt` |
| Journal Record AEAD | `AES/GCM/NoPadding` (256-bit key, 96-bit nonce, 128-bit tag, padded 4096B blocks) | Android JCA | `AeadJournal.kt` |
| Identity Keys | Deterministic `X25519` derived from sealed per-layer 32B seed via `HKDF-SHA256` | BouncyCastle `1.87` | `SignalProtocolAdapter.kt` |
| End-to-End Message Encryption | Fresh sender-side ephemeral X25519 scalar + recipient static identity public key, `HKDF-SHA256`, `AES-256-GCM` (`AAD = senderFp:recipientFp:seq`) | BouncyCastle `1.87` + JCA | `SignalProtocolAdapter.kt` |
| Screen Protection | `WindowManager.LayoutParams.FLAG_SECURE` | Android Window | `MainActivity.kt` |

---

### Message-Key Security Limitation

The current envelope uses a fresh sender-side ephemeral X25519 key but derives the shared secret against the recipient's long-term static identity public key. It does not implement a Double Ratchet or another ratchet. Consequently, it does **not** provide forward secrecy: later compromise of a recipient's static private identity key may expose previously recorded ciphertext addressed to that identity. The adapter name is a project class name; this is not the Signal Protocol.

## 5. Direct LAN Relay & Backend API (`backend/`)

### 5.1 Endpoints (`backend/internal/api/handler.go` & `cmd/server/main.go`)

| Method & Path | Purpose | Payload / Sensitivity |
|---|---|---|
| `GET /health` | Health probe used by app status indicator | `{"ok":true,"status":"ok","relay":"secure-chat"}` |
| `POST /api/v1/prekeys?identity=<fp>` | Publish X25519 public key + optional `display_name` | Public key JSON only |
| `GET /api/v1/prekeys?identity=<fp>` | Fetch recipient X25519 public key | Public key JSON only |
| `GET /api/v1/peers` | List online friends registered on relay | `[{ "identity", "name", "last_seen" }]` |
| `POST /api/v1/messages` | Queue encrypted envelope (`4096B` max payload) | Base64 `[ephPub(32) \|\| ciphertext]` + `nonce` |
| `GET /api/v1/messages?recipient=<fp>` | Poll pending encrypted envelopes for active layer | JSON array of envelopes |
| `DELETE /api/v1/messages?id=<id>&recipient=<fp>` | Acknowledge & purge delivered message from RAM | — |

### 5.2 Running the Relay for Friends on Wi-Fi
Run on your Windows host PC:
```powershell
powershell -ExecutionPolicy Bypass -File "F:\CTF\Secure Chat\secure-chat\backend\start-direct-relay.ps1"
```
- Listens on `0.0.0.0:8080`.
- Default Wi-Fi URL configured in the app: `http://192.168.1.7:8080`.
- If friends on Wi-Fi see `Relay Offline`, click **Allow access** in Windows Defender Firewall (or permit inbound TCP port `8080` on your Private Wi-Fi profile).
- For USB-tethered debugging without Wi-Fi, `start-direct-relay.ps1` automatically runs `adb reverse tcp:8080 tcp:8080` (select `USB 127.0.0.1:8080` inside Settings).

---

## 6. Verification & Build Matrix (Executed 2026-12-01)

| Suite / Artifact | Command | Result | Scope / Notes |
|---|---|---|---|
| **3-Password + Crypto Unit Tests** | `.\gradlew.bat testDebugUnitTest --no-daemon` | **4/4 PASS** (0 skipped, 0.608s) | Real `DualVaultEngine` (3-pass setup, typo preserves A, B preserves A, Critical C opens B & wipes A, N-attempt threshold) + `SignalProtocolAdapter` X25519 E2EE & tamper detection |
| **Storage Core Battery** | `cd native/storage/journal && .\gradlew.bat test --no-daemon` | **16/16 PASS** | All Section 6 AEAD journal integrity/chain/entropy tests + VaultHeader tests + `openExisting` reopen regression test |
| **Go Backend Suite** | `cd backend && go test -v ./...` | **PASS** | E2EE relay, `/api/v1/prekeys`, oversized payload check, rate limiter, ciphertext-only store |
| **ADR-001 Boundary Check** | `python ci/enforce-boundary.py && python ci/test_enforce_boundary.py` | **PASS (`CI_EXIT: 0`)** | Logs `[WARN]` for `DIRECT_LAN_MODE` (`cleartextTrafficPermitted="true"`); all Dart isolation rules strictly green |
| **Flutter Analyzer** | `cd apps/mobile && flutter analyze` | **0 issues** | Full Dart codebase analyzed cleanly |
| **Signed Release APK** | `flutter build apk --release --split-debug-info=build/app/outputs/symbols` | **PASS (`52.82 MB`)** | R8 enabled, Dart AOT (`arm64-v8a`, `armeabi-v7a`, `x86_64`), RSA-4096 Scheme v2 verified (`APKSIGNER_EXIT: 0`) |

---

## 7. Honest Limitations & Non-Goals

1. **No Tor Anonymity in This Build:** Tor was intentionally skipped per user request (`DIRECT_LAN_MODE`). Source IP and relay timing are visible on the local network unless wrapped in TLS/HTTPS or an external tunnel.
2. **Cleartext HTTP Enabled for LAN Convenience:** `network_security_config.xml` allows HTTP so local `http://192.168.x.x:8080` relays work without TLS certificates; **do not** use plain HTTP over untrusted public networks.
3. **Coercion Boundaries:** Once Critical Password C wipes Layer A, Layer A is unrecoverable even by the owner; conversely, if a persistent coercer already knows the app supports hidden volumes and refuses to accept Layer B, no deniable-storage scheme defeats sustained coercion.
4. **Best-Effort Storage Wipe & Runtime Memory:** CSPRNG overwrite and mutable-buffer zeroization are best-effort. NAND flash wear-levelling, filesystem snapshots, backups, copied data, JVM/Dart immutable strings, and garbage-collected runtime copies can retain data; the app cannot guarantee physical erasure.
5. **Demo Release Keystore:** `apps/mobile/android/app/release.keystore` (`SecureChat2026!`) is stored in repo for reproducible verification; rotate to a private secrets-managed keystore before public release.
6. **Live On-Device UI Test of This Exact APK:** No physical Android device was connected via USB during the `2026-12-01` build (`adb devices` was empty); runtime verification of `DualVaultEngine` and `SignalProtocolAdapter` was executed via JUnit on JVM.
7. **No Independent Audit:** No external third-party security firm has audited this codebase.
8. **Branch Verification:** The changes in `security-harden/crypto-wipe-2026-12-24` have not yet been built or tested on a local Android/Flutter toolchain.
