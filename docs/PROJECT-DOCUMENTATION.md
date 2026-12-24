# Secure Chat — Technical Documentation

> **Build Mode:** Direct LAN / Wi-Fi Relay (`DIRECT_LAN_MODE`, Tor intentionally skipped).
> **Notice:** No independent third-party security audit has been completed. This implementation does **not** claim to implement the Signal Protocol or Double Ratchet, and does **not** guarantee physical secure deletion on Android flash storage.

---

## A. Project Overview

**Secure Chat** is an Android messaging application designed around two core engineering principles:

1. **Strict UI / Security Core Isolation (ADR-001):** The Flutter/Dart layer handles only rendering and user input. All cryptography, vault management, key derivation, encrypted local storage, and network communication live exclusively in Kotlin (Android) behind a MethodChannel bridge.
2. **Two-Layer, Three-Password Hidden Vault (ADR-004):** A single 1 MiB CSPRNG-filled container (`vault.bin`) supports three distinct passwords opening two independent encrypted data layers, including a panic/critical password that opens the decoy layer while attempting to cryptographically erase the primary layer.

### Objectives & Main Features
- Single indistinguishable passphrase prompt after initial setup.
- Independent per-layer X25519 identity keys and AES-256-GCM encrypted append-only journals (`journal_0.bin`, `journal_1.bin`).
- End-to-end message encryption using sender-ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM (BouncyCastle `1.87`).
- Strict peer public key verification: `sendMessage` rejects any non-self recipient whose SHA-256 fingerprint does not match the fetched key and never falls back to encrypting to the sender's own key.
- Optional consecutive wrong-password auto-wipe policy for Layer A, with retry on subsequent wrong attempts if a policy wipe fails.
- Lightweight Go HTTP relay (`backend/`) for Wi-Fi LAN / USB `adb reverse` messaging and peer discovery without storing plaintext.
- `FLAG_SECURE` enabled in `MainActivity.onCreate()` to block screenshots, screen recording, and recents previews.
- Adaptive Android launcher icon (with monochrome layer for Android 13+ themed icons).

### Technology Stack

| Layer | Technology | Responsibility |
|---|---|---|
| Mobile UI | Flutter `3.47.7` / Dart `3.13.5` | Setup, single-field unlock, chat screens, dialogs, settings |
| Android Security Core | Kotlin `2.2.20`, AGP `8.11.1`, `minSdk 31`, `targetSdk 34` | Bridge, vault orchestration, crypto, HTTP transport |
| Crypto Library | BouncyCastle `bcprov-jdk18on:1.87` + JCA | Argon2id, X25519, HKDF-SHA256, AES-256-GCM, SHA-256 |
| Storage Module | `:journal` (`native/storage/journal`) | `VaultHeader`, `AeadJournal`, `CryptoPrimitives` |
| Backend Relay | Go `1.25.4` (`backend/`) | In-memory ciphertext relay, prekey store, peer directory, rate limiting |

### Repository Structure

```text
secure-chat/
├── apps/mobile/
│   ├── lib/
│   │   ├── main.dart                     # App entry & dark teal Material 3 theme
│   │   ├── bridge/messenger_bridge*.dart # Pigeon-generated Dart bridge interface
│   │   └── ui/
│   │       ├── unlock_screen.dart        # 3-password setup & single-field unlock
│   │       └── chat_screen.dart          # Unified Layer A/B chat UI, settings, peer picker
│   ├── test/widget_test.dart             # Flutter widget regression tests
│   └── android/app/src/
│       ├── main/kotlin/chat/secure/messenger/
│       │   ├── MainActivity.kt           # FLAG_SECURE + MethodChannel wiring
│       │   ├── SecureChatApplication.kt  # Application entry point
│       │   ├── MessengerBridgeImpl.kt    # Bridge implementation & peer-key verification
│       │   ├── DualVaultEngine.kt        # 3-password / 2-layer vault engine
│       │   ├── SignalProtocolAdapter.kt  # X25519 + HKDF-SHA256 + AES-256-GCM messaging
│       │   └── DirectTransport.kt        # HTTP/HTTPS relay client
│       ├── main/res/                     # Adaptive launcher icon, styles, network config
│       └── test/kotlin/.../DualPasswordAndCryptoTest.kt
├── native/storage/journal/
│   └── src/
│       ├── main/kotlin/chat/secure/storage/journal/
│       │   ├── CryptoPrimitives.kt       # JCA crypto helpers & best-effort zeroize()
│       │   ├── VaultHeader.kt            # 256-byte header, Argon2id slots, shredSlot()
│       │   └── AeadJournal.kt            # Block-based AEAD append-only journal & cryptoShred()
│       └── test/kotlin/.../AeadJournalTest.kt
├── backend/
│   ├── cmd/server/main.go                # HTTP server entry point (/health, /echo, API routes)
│   ├── internal/api/handler.go           # /api/v1/prekeys, /api/v1/peers, /api/v1/messages
│   ├── internal/store/store.go           # In-memory store (ciphertext only)
│   ├── internal/ratelimit/limiter.go     # Token-bucket rate limiter
│   └── start-direct-relay.ps1            # Windows PowerShell launcher (5.1 & 7+ compatible)
└── docs/
    ├── PROJECT-DOCUMENTATION.md          # This document
    └── PRESENTATION_GUIDE.md             # Slide deck & talking points guide
```

---

## B. Architecture

```mermaid
flowchart TB
    subgraph UI["Flutter UI Layer (Dart)"]
        US["UnlockScreen\n(Setup or Single Passphrase)"]
        CS["ChatScreen\n(Identical Layer A / B UI)"]
    end

    subgraph Bridge["Android MethodChannel"]
        MA["MainActivity\n(FLAG_SECURE + chat.secure.messenger/native)"]
        MB["MessengerBridgeImpl\n(Peer Key Verification + Session Routing)"]
    end

    subgraph Core["Kotlin Security Core"]
        DV["DualVaultEngine\n(3 Passwords / 2 Layers)"]
        SP["SignalProtocolAdapter\n(X25519 + HKDF + AES-256-GCM)"]
        DT["DirectTransport\n(HTTP/HTTPS Client)"]
    end

    subgraph Storage["Local Storage (:journal module)"]
        VH["VaultHeader (vault.bin, 1 MiB)"]
        J0["AeadJournal (journal_0.bin - Layer A)"]
        J1["AeadJournal (journal_1.bin - Layer B)"]
        CP["CryptoPrimitives"]
    end

    subgraph Relay["Go Backend (backend/)"]
        API["HTTP API Handler\n(/api/v1/prekeys, /peers, /messages, /health)"]
        MEM["MemoryStore\n(Ciphertext Only)"]
    end

    US --> MA
    CS --> MA
    MA --> MB
    MB --> DV
    MB --> SP
    MB --> DT
    DV --> VH
    DV --> J0
    DV --> J1
    DV --> CP
    SP --> CP
    DT -- "HTTP JSON (Direct LAN)" --> API
    API --> MEM
```

---

## C. Vault Design (Two Layers, Three Passwords)

### Confirmed Storage Layout (`vault.bin` — 1 MiB = `1,048,576` bytes)

Verified directly in `VaultHeader.kt` and `DualVaultEngine.kt`:

| Offset (bytes) | Size (bytes) | Field | Contents |
|---:|---:|---|---|
| `0` | `4` | `MAGIC` | ASCII `"SCV1"` |
| `4` | `2` | `VERSION` | Big-endian `u16` = `1` |
| `6` | `8` | `containerSize` | Big-endian `u64` (`1,048,576`) |
| `14` | `76` | `Slot 0` (Layer A) | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_A, slotMk_0, aad)(48)` |
| `90` | `76` | `Slot 1` (Layer B) | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_B, slotMk_1, aad)(48)` |
| `166` | `90` | Header padding | CSPRNG random bytes |
| `256` | `256` | Padding | CSPRNG random bytes |
| `512` | `92` | Wrapped Bundle 0 | `nonce(12) \|\| AES-GCM(slotMk_0, jmk_0(32) \|\| seed_0(32), "slot0-bundle/v1")(80)` |
| `1024` | `92` | Wrapped Bundle 1 | `nonce(12) \|\| AES-GCM(slotMk_1, jmk_1(32) \|\| seed_1(32), "slot1-bundle/v1")(80)` |
| `1536` | `108` | Critical Slot 2 | `salt(16) \|\| nonce(12) \|\| AES-GCM(KEK_C, jmk_1(32) \|\| seed_1(32), "SCV1-CRITICAL-SLOT2")(80)` |
| `1644` | `1,046,932` | Container padding | CSPRNG random bytes |

Both journal files (`journal_0.bin` and `journal_1.bin`) are pre-filled to at least **128 KiB** (`DUMMY_JOURNAL_SIZE = 131,072`) with CSPRNG bytes during setup so unprovisioned and wiped regions have the same size and entropy profile.

### Unlock Flow

```mermaid
flowchart TD
    Start["User enters passphrase\n(Single password field)"] --> Try01["VaultHeader.tryUnlock()\nCheck Slot 0 & Slot 1 (Argon2id + AES-GCM)"]
    Try01 -- "Matches Slot 0 (Password A)" --> OpenA["Unwrap Bundle 0 -> Open journal_0.bin\nReset failed counter = 0\nShow unified ChatScreen"]
    Try01 -- "Matches Slot 1 (Password B)" --> OpenB["Unwrap Bundle 1 -> Open journal_1.bin\nLayer A untouched\nReset failed counter = 0\nShow unified ChatScreen"]
    Try01 -- "NoMatch" --> TryC["tryUnlockCriticalSlot()\nCheck Slot 2 at offset 1536"]
    TryC -- "Matches Slot 2 (Password C)" --> ShredA["shredSlotOnlyLocked(0)\n1. Shred Slot 0 header\n2. Overwrite Bundle 0\n3. CSPRNG overwrite journal_0.bin"]
    ShredA -- "Wipe succeeds" --> OpenBC["Open journal_1.bin (same Layer B)\nReset failed counter = 0\nShow unified ChatScreen"]
    ShredA -- "Wipe or open fails" --> FailMsg["Return UnlockOutcome.Failed('Invalid passphrase')\n(Indistinguishable from wrong password)"]
    TryC -- "NoMatch" --> Wrong["handleWrongPasswordAttempt()\nIncrement counter if wipeOnWrongEnabled"]
    Wrong -- "attempts >= threshold" --> PolicyWipe["Try shredSlotOnlyLocked(0)\nOn success: counter = 0\nOn failure: keep counter >= threshold (retry next attempt)"]
    Wrong -- "attempts < threshold" --> FailMsg
    PolicyWipe --> FailMsg
```

### Key Behavioral Guarantees
- **Initial setup only** displays the three password fields (A, optional B, optional C) and optional wrong-attempt threshold.
- **After setup**, `UnlockScreen` displays **exactly one** obscured passphrase field.
- **Post-unlock UI parity:** Both Layer A and Layer B display the identical title (`Secure Chat`), outgoing bubble color (`Colors.teal[800]`), empty state, input hint, snackbars, dialogs, and fingerprint label (`Your Fingerprint:`). No `Layer A/B`, `Primary`, `Decoy`, `Hidden`, `SLOT`, or `AEAD journal` labels appear after unlock. *(Functional exception: the password-rotation / auto-wipe settings section inside Vault & Relay Settings is rendered only for Layer A because updating it requires verifying Password A; its labels use neutral phrasing.)*
- **Double-submit protection:** `_handleUnlock()` and `_handleSetup()` return immediately if `_isBusy` is true.
- **Reset error recovery:** If `resetAllVaults()` throws, `UnlockScreen` displays the error and calls `_loadVaultStatus()` to refresh `_isInitialized`.

---

## D. Cryptography

| Primitive | Parameters / Construction | Purpose | File & Function |
|---|---|---|---|
| **CSPRNG** | `java.security.SecureRandom` | Salts, nonces, master keys, identity seeds, overwrite entropy | `CryptoPrimitives.randomBytes()`, `fillRandomBytes()` |
| **Argon2id** | `m = 65,536 KiB` (64 MiB), `t = 3`, `p = 1`, `out = 32 bytes`, version 1.3 | Derive 256-bit KEK from passphrase + 16-byte salt | `VaultHeader.argon2id()`, `DualVaultEngine.argon2id()` |
| **HKDF-SHA256** | RFC 5869 (`HmacSHA256`), domain-separated `info` strings | Derive identity key, message keys, journal header & record keys/nonces | `CryptoPrimitives.hkdfSha256()` |
| **AES-256-GCM** | 256-bit key, 12-byte nonce, 16-byte tag, explicit AAD | Wrap slots/bundles, seal journal records, seal chat envelopes | `CryptoPrimitives.aesGcmSeal()`, `aesGcmOpen()` |
| **X25519** | RFC 7748 (`org.bouncycastle.math.ec.rfc7748.X25519`) | Sender-ephemeral ECDH against recipient's static identity key | `SignalProtocolAdapter.encryptMessage()`, `decryptMessage()` |
| **SHA-256** | `MessageDigest.getInstance("SHA-256")` | Identity fingerprints, safety numbers, snapshot chaining | `CryptoPrimitives.sha256()` |

### Domain-Separation Strings (Verified in Source)
- Slot A/B header AAD: `"SCV1" || u16(slotIndex) || u16(1)` (`VaultHeader.kt`)
- Wrapped bundle AAD: `"slot${slot}-bundle/v1"` (`DualVaultEngine.kt`)
- Critical Slot 2 AAD: `"SCV1-CRITICAL-SLOT2"` (`DualVaultEngine.kt`)
- Identity derivation: `"sc-e2ee/identity-x25519/v1"` (`SignalProtocolAdapter.kt`)
- Message key derivation: `"sc-e2ee/msg/v1"` (`SignalProtocolAdapter.kt`)
- Journal header key/nonce/AAD: `"sc-journal/header-key/v1"`, `"sc-journal/header-nonce/v1"`, `"sc-journal/header/v1"` (`AeadJournal.kt`)
- Journal record key/nonce/AAD: `"sc-journal/record-key/v1"`, `"sc-journal/record-nonce/v1"`, `"SCJ1" || u16(1) || regionId || u64(seq) || u8(type) || u16(len)` (`AeadJournal.kt`)

### Excerpt — Peer Key Verification (`SignalProtocolAdapter.kt`)

```kotlin
@Synchronized
fun registerPeerPublicKey(fingerprint: String, pubKeyBytes: ByteArray) {
    checkNotDestroyed()
    require(pubKeyBytes.size == X25519.POINT_SIZE) { "X25519 public key must be 32 bytes" }
    val actualFingerprint = CryptoPrimitives.sha256(pubKeyBytes)
        .joinToString("") { "%02x".format(it) }
    require(actualFingerprint == fingerprint) {
        "Peer public key SHA-256 does not match requested fingerprint"
    }
    peerPublicKeys[actualFingerprint] = pubKeyBytes.copyOf()
}
```

### Excerpt — Strict No-Fallback Encryption (`SignalProtocolAdapter.kt`)

```kotlin
@Synchronized
fun encryptMessage(recipientFingerprint: String, plaintext: ByteArray): EncryptedEnvelope {
    checkNotDestroyed()
    val targetPubBytes = peerPublicKeys[recipientFingerprint]
        ?: throw IllegalStateException("Verified peer public key unavailable")
    // ... fresh ephemeral X25519 + HKDF-SHA256 + AES-256-GCM ...
}
```

---

## E. Secure Deletion / Crypto-Shredding

When **Password C** is entered (or when wrong-password policy threshold triggers, or on manual erase):

1. `DualVaultEngine.shredSlotOnlyLocked(slot)` attempts **every** independent storage target even if one fails, collecting suppressed exceptions and throwing `IllegalStateException` only after all targets have been attempted:
   - Calls `VaultHeader.shredSlot(vaultFile, slot)` — overwrites the 76-byte slot at offset `14 + slot * 76` with CSPRNG bytes and calls `raf.fd.sync()`.
   - Calls `overwriteRandomVaultRegion(WRAP_BASE_OFFSET + slot * WRAP_STRIDE, BUNDLE_BLOB_SIZE)` — overwrites the 92-byte wrapped key bundle at offset `512 + slot * 512` and calls `raf.fd.sync()`.
   - Calls `fillWithCsprng(journalFile(slot), maxOf(length, DUMMY_JOURNAL_SIZE))` — overwrites the entire journal file (minimum 128 KiB) with CSPRNG bytes and calls `raf.fd.sync()`.
2. When shredding Layer 1 manually, the Critical Slot 2 region (`offset 1536`, `108 bytes`) is also overwritten.
3. On full reset (`resetAllVaults()`), both journal files and the **entire** `vault.bin` container (minimum 1 MiB) are overwritten with CSPRNG bytes and synced before unlinking (or truncating to 0 if deletion fails), and `failed_unlock_attempts` is reset to `0`.
4. `AeadJournal.cryptoShred()` zeroizes the in-memory `masterKey` and `prevSnapshotDigest`, marks the journal closed, and overwrites the entire file with fresh CSPRNG bytes (`fd.sync()`).
5. `CryptoPrimitives.zeroize(ByteArray?)` and `CryptoPrimitives.zeroize(CharArray?)` perform best-effort buffer clearing.

### Important Distinctions & Honest Limitations
- **Cryptographic erasure:** Destroying the slot key and wrapped bundle makes the ciphertext mathematically infeasible to decrypt without the destroyed key.
- **Logical file overwriting:** Overwriting file offsets with random bytes replaces the current logical blocks exposed by the filesystem.
- **File deletion:** Unlinking removes directory entries; it does not scrub underlying flash cells.
- **Physical deletion (NOT guaranteed):** Android devices use flash storage with wear-leveling / Flash Translation Layers (FTL), copy-on-write filesystems, and OS caches. Physical erasure of prior flash pages **cannot be guaranteed** by app-level code.
- **Runtime memory (NOT guaranteed):** Immutable JVM/Kotlin `String` objects, Dart strings, JCA provider copies, and garbage-collected memory copies cannot be reliably zeroized by application code.

---

## F. Messaging Implementation

1. **Pre-send verification (`MessengerBridgeImpl.sendMessage`):** Calls `ensureVerifiedPeerKey(...)`. If the recipient is not `self` and no verified key is registered, fetches `/api/v1/prekeys?identity=<fp>`, decodes Base64, checks length `== 32`, and validates SHA-256 fingerprint match via `SignalProtocolAdapter.registerPeerPublicKey`. On any failure, returns `SendResult(success = false, relayed = false, errorClass = ...)` (`PeerKeyFetchFailed`, `PeerKeyNotFound`, `PeerKeyInvalid`, `PeerKeyFingerprintMismatch`, or `PeerKeyUnavailable`).
2. **Encryption:** Calls `adapter.encryptMessage(targetFp, plaintextBytes)` producing `{senderFingerprint, recipientFingerprint, sequence, ephemeralPubKey(32), nonce(12), ciphertext+tag}`.
3. **Local journal storage:** Appends a JSON record (`id`, `peer`, `sender`, `text`, `ts`, `out`) to the active layer's `AeadJournal` (`RecordType.DATA`, fixed `4096`-byte blocks with padded plaintext up to `4052` bytes).
4. **Relay transport:** Posts `{id, sender_identity, recipient_identity, sequence, nonce, ciphertext (ephemeralPubKey || sealed), created_at}` to `POST /api/v1/messages`.
5. **Receive & decrypt (`MessengerBridgeImpl.syncMessages`):** Polls `GET /api/v1/messages?recipient=<ownFp>`, splits the leading 32-byte `ephemeralPubKey` from ciphertext, decrypts with `adapter.decryptMessage(env)`, appends to the active journal, marks ID in `seenIncomingIds`, and sends `DELETE /api/v1/messages?id=<id>&recipient=<ownFp>`.
6. **Lock / shred UI safety (`chat_screen.dart`):** Sets `_isLockingOrShredding = true`, cancels polling timers, clears `_messages`, `_msgController`, `_peerNames`, and `_ownFingerprint`, triggers `setState(...)`, ignores all late async completions, and calls `lockVault()` / `shredLayer()`.

---

## G. Backend & Direct LAN Relay

- **Entry point:** `backend/cmd/server/main.go` (default flag `-addr 127.0.0.1:8080`; `start-direct-relay.ps1` launches with `0.0.0.0:8080`).
- **Storage:** `backend/internal/store/store.go` — purely in-memory (`MemoryStore`), holding ciphertext envelopes only (`MaxQueuePerRecipient = 1000`, `MaxPayloadBytes = 4096`).
- **Rate limiting:** `backend/internal/ratelimit/limiter.go` — token bucket (`60` burst, `10 req/s` refill per identity).
- **HTTP Endpoints:**
  - `GET /health` — liveness check (`{"ok":true,"status":"ok","relay":"secure-chat"}`).
  - `GET /echo` — diagnostic echo endpoint.
  - `POST/GET /api/v1/prekeys?identity=<fp>` — store/fetch peer public key bundle.
  - `GET /api/v1/peers` — list online peers (`identity`, `name`, `last_seen`).
  - `POST /api/v1/messages` — enqueue encrypted envelope (`202 Accepted`).
  - `GET /api/v1/messages?recipient=<fp>` — fetch queued envelopes.
  - `DELETE /api/v1/messages?id=<id>&recipient=<fp>` — remove delivered envelope.
- **Transport security:** In `DIRECT_LAN_MODE`, `network_security_config.xml` allows cleartext HTTP so devices on the same private Wi-Fi can reach `http://<PC_IP>:8080`. Traffic metadata (IPs, fingerprints, timing, message sizes) is visible to anyone on the LAN; the relay does not authenticate clients or prekey uploads. **Tor is not enabled in this build.**
- **Windows startup script (`backend/start-direct-relay.ps1`):** Compatible with Windows PowerShell 5.1 and PowerShell 7+. Safely captures native `adb.exe` stdout/stderr without letting the harmless `* daemon not running; starting now at tcp:5037` message abort the script, checks `$LASTEXITCODE` for real errors, prints clear status messages for missing/unauthorized/no device, and prioritizes the `Wi-Fi` interface IPv4 address.

---

## H. Important Source Code Walkthrough

| File | Primary Responsibility | Key Symbols |
|---|---|---|
| `native/storage/journal/.../CryptoPrimitives.kt` | Standard JCA wrappers & buffer clearing | `randomBytes`, `fillRandomBytes`, `sha256`, `hkdfSha256`, `aesGcmSeal`, `aesGcmOpen`, `constantTimeEquals`, `zeroize(ByteArray?)`, `zeroize(CharArray?)` |
| `native/storage/journal/.../VaultHeader.kt` | 256-byte container header & Argon2id slots | `createContainer`, `provisionSlot`, `tryUnlock`, `shredSlot`, `argon2id` |
| `native/storage/journal/.../AeadJournal.kt` | Append-only 4 KiB-block AEAD journal | `createNew`, `openExisting`, `append`, `snapshot`, `readAllWithStatus`, `verifyChain`, `reprovision`, `cryptoShred` |
| `apps/mobile/android/.../DualVaultEngine.kt` | 3-password / 2-layer vault orchestration | `setupVault`, `unlockVault`, `updateSecondaryPasswords`, `updateWipePolicyAuthorized`, `lockVault`, `shredLayer`, `resetAllVaults`, `handleWrongPasswordAttempt`, `shredSlotOnlyLocked` |
| `apps/mobile/android/.../SignalProtocolAdapter.kt` | X25519 + HKDF-SHA256 + AES-256-GCM E2EE | `registerPeerPublicKey`, `computeSafetyNumber`, `encryptMessage`, `decryptMessage`, `destroy` |
| `apps/mobile/android/.../MessengerBridgeImpl.kt` | MethodChannel bridge & transport orchestration | `ensureVerifiedPeerKey`, `sendMessage`, `getConversation`, `syncMessages`, `lockVault`, `shredLayer`, `resetAllVaults` |
| `apps/mobile/android/.../MainActivity.kt` | Android entry, `FLAG_SECURE`, MethodChannel | `onCreate`, `configureFlutterEngine`, `onDestroy` |
| `apps/mobile/android/.../DirectTransport.kt` | Direct HTTP/HTTPS relay client | `updateServerUrl`, `checkHealth`, `request` |
| `apps/mobile/lib/ui/unlock_screen.dart` | Setup & single-field unlock screen | `_handleSetup`, `_handleUnlock`, `_confirmResetVault`, `_loadVaultStatus` |
| `apps/mobile/lib/ui/chat_screen.dart` | Unified chat UI & dialog management | `_loadInitialData`, `_syncIncoming`, `_sendMessage`, `_lockAndSwitchPassword`, `_handleShred`, `_showDoublePasswordAndSettingsDialog` |

---

## I. Limitations & Future Development

### Confirmed Current Limitations
1. **No forward secrecy / not Signal Protocol:** Uses sender-ephemeral X25519 ECDH with the recipient's static identity key (no Double Ratchet or one-time prekeys).
2. **No cryptographic sender authentication:** Envelopes carry unauthenticated `sender_identity` metadata; messages are not signed by the sender's long-term key.
3. **No relay authentication or TLS in LAN mode:** Direct LAN HTTP traffic has no TLS, client authentication, or signed prekey directory.
4. **Best-effort secure deletion & zeroization:** Flash wear-leveling, FTL, OS caches, and immutable JVM/Dart strings prevent absolute erasure guarantees.
5. **Cross-layer write race:** `MessengerBridgeImpl` launches IO coroutines without a bridge-level session mutex around lock/shred transitions.
6. **No independent third-party audit.**

### Recommended Future Enhancements
- Replace static-recipient ECDH with a proper ratcheted protocol (e.g., X3DH + Double Ratchet) and add authenticated sender signatures.
- Enforce TLS/mTLS (or restore Tor onion transport) and signed prekey bundles.
- Serialize bridge operations with a coroutine `Mutex` tied to session generation IDs.
- Benchmark Argon2id parameters on target mid-range Android devices.

---

## J. Testing & Validation

### Automated Test Commands
```powershell
# Kotlin journal & Android app unit tests
cd apps\mobile\android
.\gradlew.bat :journal:test :app:testDebugUnitTest --rerun-tasks

# Flutter static analysis & widget tests
cd apps\mobile
flutter analyze
flutter test

# Go backend unit & E2E tests
cd backend
go test -v ./...

# Release APK build
cd apps\mobile
flutter build apk --release
```

### Manual Android Test Checklist
1. Install APK on Android 12+ (`minSdk 31`), create vault with distinct Passwords A, B, and C.
2. Confirm unlock screen shows **one** password field after lock.
3. Confirm Password A opens real chats, Password B opens decoy chats without wiping A, and wrong passwords fail generically.
4. Confirm Layer A and Layer B chat screens appear visually identical with no layer-identifying labels.
5. Enter Password C: confirm it opens Layer B and that Password A can no longer unlock Layer A.
6. Test `start-direct-relay.ps1` with two phones on the same Wi-Fi network, setting `http://<PC_IP>:8080` in Vault & Relay Settings.
