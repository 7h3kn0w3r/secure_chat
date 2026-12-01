# Secure Chat

Privacy-first, end-to-end encrypted Android messenger built with a strict **Flutter UI / Kotlin Security Core** isolation boundary (ADR-001) and a **3-Password Hidden Vault** (`DualVaultEngine`).

> **Current Build Mode (`2026-12-01`):** Direct LAN / Wi-Fi Relay mode (Tor skipped per owner request) with **3-Password Critical-Wipe Vault**. For the original Tor-only FCT-1 on-device proof (`2026-11-16`), see `evidence/` and `apps/mobile/fct1/`. **No component is independently audited.**

## Key Features (Post-Renewal)

- **3-Password Hidden Vault (`DualVaultEngine.kt` + `VaultHeader.kt` + `AeadJournal.kt`):**
  1. **Password 1 (Layer A — Primary):** Unlocks real chats (`journal_0.bin`) and real X25519 identity.
  2. **Password 2 (Layer B — Normal Fake):** Unlocks fake cover chats (`journal_1.bin`) and decoy X25519 identity **without** erasing Layer A.
  3. **Password 3 (Critical / Panic):** Unlocks the **same Layer B** fake chats while **immediately and permanently crypto-shredding Layer A** (overwriting Slot 0, wrapped key bundle, and `journal_0.bin` with OS CSPRNG bytes).
- **End-to-End Encryption (`SignalProtocolAdapter.kt`):** Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM via BouncyCastle `1.87`. Each layer maintains a completely independent cryptographic identity.
- **Direct LAN Relay & Friends Directory (`DirectTransport.kt` + `backend/`):** Connects directly over Wi-Fi/LAN (`http://192.168.1.7:8080` default) or USB `adb reverse` (`127.0.0.1:8080`) with live `/api/v1/peers` discovery.
- **ADR-001 UI Isolation & `FLAG_SECURE`:** Dart receives only display strings and public fingerprints; screenshots/screen-recording blocked in `MainActivity.kt`.

## Quick Start

1. **Install Release APK** on Android 12+ (`minSdk 31`):
   - APK: `release/app-release.apk` (`55,389,732` bytes, RSA-4096 signed, SHA-256 `C52D18BF4C6C77C90621B24B3C2B52203975C2E5131B63396E9BC397FBA266B0`)
   ```powershell
   & "D:\DFIRTOOLS\Sdk\platform-tools\adb.exe" install -r "release\app-release.apk"
   ```
2. **Start Go Relay Server** (optional; 3-Password local vault also works offline):
   ```powershell
   powershell -ExecutionPolicy Bypass -File "backend\start-direct-relay.ps1"
   ```

## Documentation & Reports

| Document | Contents |
|---|---|
| `docs/PROJECT-DOCUMENTATION.md` | Full post-renewal technical, cryptographic, 3-password, and operator guide |
| `docs/FINAL-EXPLANATION.md` | Detailed architectural walkthrough, bug-fix notes, and risk register |
| `FINAL-REPORT.md` | Authoritative status matrix and honest verification record |
| `docs/architecture/decisions/` | ADR-001..004 design decisions |
| `docs/security/` | AEAD journal format, cryptography rules, threat model |

## Verification Summary (`2026-12-01`)

| Check | Verdict |
|---|---|
| `native/storage/journal` (`./gradlew test`) | **16/16 PASS** |
| `DualPasswordAndCryptoTest` (`./gradlew testDebugUnitTest`) | **4/4 PASS** (includes 3-Password Critical-Wipe test) |
| Go Backend (`go test -v ./...`) | **PASS** |
| ADR-001 Boundary (`python ci/enforce-boundary.py`) | **PASS** (with `DIRECT_LAN_MODE` warning) |
| Flutter Analyzer (`flutter analyze`) | **0 issues** |
| Release APK Signature (`apksigner verify`) | **PASS (Scheme v2, RSA-4096)** |
| Independent Third-Party Audit | **None** |

## License

AGPL-3.0. See `LICENSE.md`.
