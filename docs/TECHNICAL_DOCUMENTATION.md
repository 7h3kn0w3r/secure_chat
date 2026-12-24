# Secure Chat — Technical Documentation

> **Build Mode:** Direct LAN / Wi-Fi Relay (`DIRECT_LAN_MODE`, Tor intentionally skipped).
> **Notice:** No independent third-party security audit has been completed. This app does **not** implement the Signal Protocol or Double Ratchet, and does **not** guarantee physical deletion on Android flash storage.

This index links the full modular technical documentation set:

- [ARCHITECTURE.md](ARCHITECTURE.md) — System architecture, Flutter–Kotlin isolation, Mermaid diagrams, and data flows.
- [VAULT_AND_CRYPTO_SHREDDING.md](VAULT_AND_CRYPTO_SHREDDING.md) — Two-layer, three-password vault layout, exact offsets, unlock/shred/reset flows, and flash-storage limitations.
- [SECURITY_AND_CRYPTOGRAPHY.md](SECURITY_AND_CRYPTOGRAPHY.md) — Argon2id, X25519, HKDF-SHA256, AES-256-GCM, peer-key verification, source excerpts, and remaining security concerns.
- [BACKEND_AND_RELAY.md](BACKEND_AND_RELAY.md) — Go relay structure, HTTP API, Direct LAN workflow, Windows PowerShell startup script, and optional USB `adb reverse`.
- [TESTING_AND_BUILD.md](TESTING_AND_BUILD.md) — Build commands, automated tests, historical vs. current results, and manual Android testing workflow.
- [PRESENTATION_GUIDE.md](PRESENTATION_GUIDE.md) — Standalone slide-by-slide outline, talking points, demo workflow, and security glossary.

## Project Overview & Objectives
**Secure Chat** is an Android messaging application built around two core goals:
1. **Strict UI / Security Core Isolation (ADR-001):** Flutter handles only display and user input; Kotlin owns all cryptography, encrypted local storage, vault logic, and HTTP relay transport behind the `chat.secure.messenger/native` `MethodChannel`.
2. **Two-Layer, Three-Password Hidden Vault (ADR-004):** A single 1 MiB CSPRNG-filled container (`vault.bin`) supports three distinct passwords opening two independent encrypted data layers, with Password C opening the decoy layer while attempting to cryptographically erase the primary layer.

## Technology Stack
| Component | Technology | Responsibility |
|---|---|---|
| Mobile UI | Flutter `3.47.7` / Dart `3.13.5` | Setup, single-field unlock, unified chat UI, dialogs |
| Android Core | Kotlin `2.2.20`, AGP `8.11.1`, `minSdk 31`, `targetSdk 34` | `MainActivity`, bridge, vault orchestration, crypto, HTTP transport |
| Crypto Library | BouncyCastle `bcprov-jdk18on:1.87` + JCA | Argon2id, X25519, HKDF-SHA256, AES-256-GCM, SHA-256 |
| Journal Module | `:journal` (`native/storage/journal`) | `VaultHeader`, `AeadJournal`, `CryptoPrimitives` |
| Backend Relay | Go `1.25.4` (`backend/`) | In-memory ciphertext relay, prekey store, peer directory, rate limiter |

## Important Source File Walkthrough
| File | Responsibility | Key Classes / Functions |
|---|---|---|
| `apps/mobile/lib/ui/unlock_screen.dart` | Initial 3-password setup & single-field unlock | `UnlockScreen`, `_handleSetup`, `_handleUnlock`, `_confirmResetVault`, `_loadVaultStatus` |
| `apps/mobile/lib/ui/chat_screen.dart` | Unified Layer A/B chat UI, settings & peer picker | `ChatScreen`, `_loadInitialData`, `_syncIncoming`, `_sendMessage`, `_lockAndSwitchPassword`, `_handleShred` |
| `apps/mobile/android/.../MainActivity.kt` | `FLAG_SECURE` + MethodChannel wiring | `onCreate`, `configureFlutterEngine`, `onDestroy` |
| `apps/mobile/android/.../MessengerBridgeImpl.kt` | Bridge implementation & strict peer-key verification | `ensureVerifiedPeerKey`, `sendMessage`, `getConversation`, `syncMessages`, `lockVault`, `shredLayer`, `resetAllVaults` |
| `apps/mobile/android/.../DualVaultEngine.kt` | 3-password / 2-layer vault orchestration | `setupVault`, `unlockVault`, `updateSecondaryPasswords`, `updateWipePolicyAuthorized`, `shredSlotOnlyLocked`, `handleWrongPasswordAttempt`, `resetAllVaults` |
| `apps/mobile/android/.../SignalProtocolAdapter.kt` | Ephemeral-sender X25519 + HKDF-SHA256 + AES-256-GCM | `registerPeerPublicKey`, `computeSafetyNumber`, `encryptMessage`, `decryptMessage`, `destroy` |
| `apps/mobile/android/.../DirectTransport.kt` | HTTP/HTTPS relay client | `updateServerUrl`, `checkHealth`, `request` |
| `native/storage/journal/.../VaultHeader.kt` | 256-byte header & Argon2id slots | `createContainer`, `provisionSlot`, `tryUnlock`, `shredSlot`, `argon2id` |
| `native/storage/journal/.../AeadJournal.kt` | Append-only 4 KiB-block AEAD journal | `createNew`, `openExisting`, `append`, `snapshot`, `readAllWithStatus`, `verifyChain`, `reprovision`, `cryptoShred` |
| `native/storage/journal/.../CryptoPrimitives.kt` | Standard JCA wrappers & best-effort zeroization | `randomBytes`, `fillRandomBytes`, `sha256`, `hkdfSha256`, `aesGcmSeal`, `aesGcmOpen`, `constantTimeEquals`, `zeroize` |
| `backend/cmd/server/main.go` | Go relay HTTP server | `main` (`/health`, `/echo`, API mux) |
| `backend/internal/api/handler.go` | REST handlers | `handlePrekeys`, `handlePeers`, `handleMessages` |
| `backend/internal/store/store.go` | In-memory ciphertext-only queue | `MemoryStore`, `PutPreKey`, `GetPreKey`, `ListPeers`, `EnqueueMessage`, `GetMessages`, `DeleteMessage` |
| `backend/start-direct-relay.ps1` | Windows LAN relay launcher | `Resolve-AdbExecutable`, `Invoke-AdbCommand` |
