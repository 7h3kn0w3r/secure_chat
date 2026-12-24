# Secure Chat — Presentation Guide

A concise slide-by-slide and technical talking-points guide for presenting **Secure Chat** without needing the full source repository open.

---

## 1. Project Introduction & Objectives
- **What it is:** A privacy-focused Android messenger built with Flutter (UI), Kotlin (security/crypto core), and a lightweight Go LAN relay.
- **Core goals:**
  1. Keep all cryptography, storage, and networking strictly isolated in native Kotlin (ADR-001).
  2. Provide a single-prompt **two-layer, three-password vault** with best-effort cryptographic erasure of the primary layer under Password C.
  3. Prevent silent insecure fallbacks (no encrypting to our own key on peer-key mismatch/failure).
  4. Be honest about cryptographic scope and flash-storage erasure limitations.

---

## 2. Suggested PowerPoint Slide Order (12 Slides)

1. **Title Slide** — Secure Chat: End-to-End Encrypted Android Messenger with Hidden Vault.
2. **Problem Statement & Motivation** — Local device seizure risks, plaintext storage exposure, and why UI/crypto separation matters.
3. **High-Level Architecture** — Flutter UI → MethodChannel (`FLAG_SECURE`) → Kotlin Security Core (`DualVaultEngine`, `SignalProtocolAdapter`, `DirectTransport`) → `:journal` storage + Go LAN Relay.
4. **Strict UI / Security Boundary (ADR-001)** — Dart only sees display strings and public fingerprints; Kotlin owns all keys, files, and HTTP calls.
5. **Two-Layer, Three-Password Vault Design** — Setup (A, B, C) vs. single-field unlock; `vault.bin` (1 MiB) layout (`SCV1` header at `0`, slots at `14` & `90`, bundles at `512` & `1024`, critical slot at `1536`).
6. **Password Paths Flowchart** — Password A → Layer A; Password B → Layer B (preserves A); Password C → shreds A then opens Layer B; Wrong password → generic failure + optional retryable policy wipe.
7. **Cryptography Stack** — Argon2id (`64 MiB`, `t=3`, `p=1`), X25519 (ephemeral sender ECDH), HKDF-SHA256, AES-256-GCM (12-byte nonce, 16-byte tag, AAD), SHA-256 fingerprints.
8. **Messaging & Peer Verification Flow** — Fetch prekey → verify SHA-256 fingerprint → reject on mismatch/failure → encrypt → append to 4 KiB-block AEAD journal → relay ciphertext over Go backend.
9. **Crypto-Shredding & Memory Hygiene** — Overwriting header slot + wrapped bundle + full journal with CSPRNG bytes (`fd.sync()`), `AeadJournal.cryptoShred()`, `CryptoPrimitives.zeroize()`, and UI clearing on lock.
10. **Honest Security Limitations** — No Double Ratchet / forward secrecy (not Signal Protocol), no sender signatures, cleartext HTTP in LAN mode, no physical flash-erasure guarantee, JVM/Dart string immutability.
11. **Verification & Demo Workflow** — Automated test suite results (Kotlin, Flutter, Go, PowerShell), adaptive launcher icon, live demo steps on two phones + Go relay.
12. **Future Work & Q&A** — X3DH/Double Ratchet, sender signatures, TLS/Tor transport, coroutine mutex for cross-layer transitions, third-party audit.

---

## 3. Key Technical Talking Points
- **Why Argon2id (64 MiB, t=3, p=1)?** Memory-hard KDF slows offline brute-force attacks on weak passphrases while remaining practical on modern Android (`minSdk 31`).
- **Why identical UI for Layers A and B?** Eliminates visual cues (`SLOT 0/1`, different colors, layer labels) that would reveal which layer is unlocked.
- **Why mask critical/policy wipe failures as `"Invalid passphrase"`?** Distinguishing a wipe error from a bad password would leak that the user entered Password C or hit the wipe threshold.
- **Why refuse encryption when peer key verification fails?** Falling back to our own public key silently breaks recipient delivery and hides spoofed/failed key lookups.
- **Why explain flash-storage limits?** Overwriting files is *logical* overwriting; flash translation layers and wear leveling can retain old physical pages. Cryptographic erasure of the wrapped key material is the primary defense, not physical cell scrubbing.

---

## 4. Demo Workflow
1. Launch `backend\start-direct-relay.ps1` on the host PC (note the printed `http://<PC_IP>:8080`).
2. Install the APK on Android 12+ and create a vault with Passwords A, B, and C.
3. Add a message in Layer A, lock the app, and show the **single password field**.
4. Unlock with Password B → show decoy chats with identical UI.
5. Lock, unlock with Password A → prove Layer A is still intact.
6. Lock, unlock with Password C → opens Layer B and destroys access to Layer A.
7. Lock, try Password A → fails identically to a wrong password.

---

## 5. Security Terms Glossary
- **AEAD (Authenticated Encryption with Associated Data):** Encryption mode (here AES-256-GCM) that protects both confidentiality and integrity, rejecting tampered ciphertexts or mismatched metadata (AAD).
- **Argon2id:** Memory-hard password-based key derivation function resistant to GPU/ASIC brute-force attacks.
- **Crypto-shredding:** Making encrypted data permanently unrecoverable by destroying/overwriting the keys needed to decrypt it.
- **CSPRNG:** Cryptographically Secure Pseudorandom Number Generator (`SecureRandom`).
- **Forward Secrecy:** Property ensuring compromise of long-term keys does not expose past session ciphertexts *(not currently provided by this static-recipient design)*.
- **FTL (Flash Translation Layer):** Storage controller layer that maps logical file offsets to physical flash pages for wear leveling.
- **HKDF-SHA256:** HMAC-based Extract-and-Expand Key Derivation Function (RFC 5869) used to derive independent, domain-separated keys.
- **X25519:** Elliptic-curve Diffie-Hellman (ECDH) key agreement over Curve25519.
