# Secure Chat

Privacy-first, end-to-end encrypted Android messenger built with a strict **Flutter UI / Kotlin Security Core** isolation boundary and a **two-layer, three-password hidden vault** (`DualVaultEngine`).

> **Build Mode:** Direct LAN / Wi-Fi Relay (`DIRECT_LAN_MODE`, Tor intentionally skipped).
> **Security Notice:** No independent third-party audit has been completed. This app uses sender-ephemeral X25519 + HKDF-SHA256 + AES-256-GCM (it is **not** the Signal Protocol / Double Ratchet and does **not** provide forward secrecy).

## Key Features

- **Two-Layer, Three-Password Vault (`DualVaultEngine.kt` + `VaultHeader.kt` + `AeadJournal.kt`):**
  1. **Password A (Slot 0):** Unlocks Layer A (`journal_0.bin`).
  2. **Password B (Slot 1):** Unlocks Layer B (`journal_1.bin`) **without** erasing Layer A.
  3. **Password C (Slot 2):** Unlocks the **same** Layer B while attempting to crypto-shred Layer A (overwriting Slot 0, its wrapped bundle, and `journal_0.bin` with CSPRNG bytes).
- **Single-Field Unlock & Layer UI Parity:** After setup, unlock shows exactly one passphrase field. Layer A and Layer B chat screens share identical titles, colors, hints, dialogs, and fingerprint labels.
- **End-to-End Encryption (`SignalProtocolAdapter.kt`):** Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM via BouncyCastle `1.87`, with strict SHA-256 peer-key verification and no fallback to the sender's own key.
- **Best-Effort Memory & Wipe Hygiene:** `CryptoPrimitives.zeroize()` for byte/char buffers, retryable wrong-attempt policy wipes, generic `"Invalid passphrase"` failure masking, and immediate UI clearing/async guards on lock or shred.
- **Direct LAN Relay (`backend/` + `DirectTransport.kt`):** Lightweight Go in-memory ciphertext relay with `/api/v1/peers` discovery, `/api/v1/prekeys`, and `/api/v1/messages`.
- **`FLAG_SECURE`:** Screenshots, screen recording, and recents previews are blocked in `MainActivity.kt`.
- **Android Adaptive Icon:** Separate dark charcoal background, transparent teal foreground, and monochrome layer for Android 13+ themed icons.

## Architecture Overview

```text
Flutter UI (Dart)
   └── MethodChannel ("chat.secure.messenger/native", FLAG_SECURE)
          └── Kotlin Security Core (Android)
                 ├── DualVaultEngine   ──► VaultHeader (vault.bin, 1 MiB)
                 │                     └── AeadJournal (journal_0.bin / journal_1.bin)
                 ├── SignalProtocolAdapter (X25519 + HKDF-SHA256 + AES-256-GCM)
                 └── DirectTransport   ──► Go Relay (backend/, HTTP JSON)
```

## Quick Start

### 1. Start the Go Direct LAN Relay (Windows PowerShell)
```powershell
cd backend
.\start-direct-relay.ps1
```
- Allows connections on your private Wi-Fi (`http://<PC_IP>:8080`, default port `8080`).
- Safely handles `adb.exe` startup stderr on both PowerShell 5.1 and 7+.
- If using USB debugging instead of Wi-Fi, an authorized device automatically gets `adb reverse tcp:8080 tcp:8080` (`http://127.0.0.1:8080`).

### 2. Install on Android 12+ (`minSdk 31`)
```powershell
adb install -r path\to\app-release.apk
```
Or sideload the APK from [GitHub Releases](https://github.com/7h3kn0w3r/secure_chat/releases).

### 3. Build & Test
```powershell
# Kotlin unit tests
cd apps\mobile\android
.\gradlew.bat :journal:test :app:testDebugUnitTest

# Flutter analysis & widget tests
cd apps\mobile
flutter analyze
flutter test

# Go backend tests
cd backend
go test -v ./...

# Release APK (requires local key.properties / keystore)
cd apps\mobile
flutter build apk --release
```

## Documentation

| Document | Contents |
|---|---|
| [docs/TECHNICAL_DOCUMENTATION.md](docs/TECHNICAL_DOCUMENTATION.md) | Documentation index, project overview, tech stack, and source file walkthrough |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture, Flutter–Kotlin isolation, and Mermaid diagrams |
| [docs/VAULT_AND_CRYPTO_SHREDDING.md](docs/VAULT_AND_CRYPTO_SHREDDING.md) | Two-layer, three-password vault layout, offsets, and crypto-shredding limitations |
| [docs/SECURITY_AND_CRYPTOGRAPHY.md](docs/SECURITY_AND_CRYPTOGRAPHY.md) | Argon2id, X25519, HKDF-SHA256, AES-256-GCM, peer-key verification, and known concerns |
| [docs/BACKEND_AND_RELAY.md](docs/BACKEND_AND_RELAY.md) | Go relay API, same-Wi-Fi workflow, and PowerShell startup script |
| [docs/TESTING_AND_BUILD.md](docs/TESTING_AND_BUILD.md) | Build commands, automated test results, and manual Android checklist |
| [docs/PRESENTATION_GUIDE.md](docs/PRESENTATION_GUIDE.md) | Slide-by-slide outline, talking points, demo workflow, and glossary |

## Security Limitations & Disclaimer

- **Not Signal Protocol / No Forward Secrecy:** Uses sender-ephemeral X25519 against the recipient's static identity key (no Double Ratchet).
- **No Sender Authentication / Unauthenticated LAN Relay:** Envelopes are not sender-signed, and LAN HTTP traffic has no TLS or prekey authentication.
- **Best-Effort Erasure Only:** File overwrites and `zeroize()` cannot guarantee physical deletion from Android flash storage (FTL/wear leveling) or erase immutable JVM/Dart runtime strings.
- **No Independent Audit:** Use for educational/research evaluation, not high-stakes operational security.

## License

AGPL-3.0. See [LICENSE.md](LICENSE.md).
