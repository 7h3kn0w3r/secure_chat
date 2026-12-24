# Security & Cryptography

> **Important:** Secure Chat does **not** implement the Signal Protocol or Double Ratchet. It uses sender-ephemeral X25519 ECDH with the recipient's **static** identity key and does **not** provide forward secrecy.

## Cryptographic Primitives

| Algorithm | Parameters | Purpose | Implementation |
|---|---|---|---|
| **CSPRNG** | `java.security.SecureRandom` | Salts, nonces, master keys, seeds, overwrite entropy | `CryptoPrimitives.randomBytes()`, `fillRandomBytes()` |
| **Argon2id** | `m=65536 KiB`, `t=3`, `p=1`, `out=32 B`, v1.3 | Derive KEK from passphrase + 16-byte salt | `VaultHeader.argon2id()`, `DualVaultEngine.argon2id()` |
| **HKDF-SHA256** | RFC 5869 (`HmacSHA256`) | Domain-separated key/nonce derivation | `CryptoPrimitives.hkdfSha256()` |
| **AES-256-GCM** | 256-bit key, 12-byte nonce, 16-byte tag, AAD | Slots, bundles, journal records, chat envelopes | `CryptoPrimitives.aesGcmSeal()`, `aesGcmOpen()` |
| **X25519** | RFC 7748 (`bcprov-jdk18on:1.87`) | Ephemeral-sender ECDH key agreement | `SignalProtocolAdapter.encryptMessage()`, `decryptMessage()` |
| **SHA-256** | JCA `MessageDigest` | Identity fingerprints, safety numbers, snapshot chain | `CryptoPrimitives.sha256()` |

## Peer Public-Key Verification (No Self-Encryption Fallback)

In `MessengerBridgeImpl.kt`, `ensureVerifiedPeerKey(...)` runs before encrypting to any non-self recipient:
1. Checks if `targetFp == ownFp` or already registered.
2. Fetches `/api/v1/prekeys?identity=<targetFp>`.
3. Decodes Base64 `identity_key`, requires length `32`, and calls `adapter.registerPeerPublicKey(targetFp, pkBytes)`.
4. Returns a clear `errorClass` on failure: `PeerKeyFetchFailed`, `PeerKeyNotFound`, `PeerKeyInvalid`, `PeerKeyFingerprintMismatch`, or `PeerKeyUnavailable`.
5. `sendMessage` returns `SendResult(success = false, relayed = false, errorClass = ...)` **without** encrypting, appending to the journal, or posting to the relay.

```kotlin
// SignalProtocolAdapter.kt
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

@Synchronized
fun encryptMessage(recipientFingerprint: String, plaintext: ByteArray): EncryptedEnvelope {
    checkNotDestroyed()
    val targetPubBytes = peerPublicKeys[recipientFingerprint]
        ?: throw IllegalStateException("Verified peer public key unavailable")
    // ... fresh ephemeral X25519 + HKDF-SHA256 + AES-256-GCM ...
}
```

## Memory Cleanup (`CryptoPrimitives.zeroize`)

```kotlin
fun zeroize(arr: ByteArray?) {
    if (arr != null) arr.fill(0)
}

fun zeroize(arr: CharArray?) {
    if (arr != null) arr.fill('\u0000')
}
```
Callers zeroize temporary passphrase `CharArray`s, derived KEKs, wrapped bundle plaintext, record keys, nonces, AADs, and decrypted message buffers in `finally` blocks. `SignalProtocolAdapter.destroy()` zeroizes `privateKeyBytes` and cached peer keys.

## Remaining Security Concerns (Honest Assessment)
1. **No sender authentication:** Message envelopes do not carry a sender signature bound to the sender's identity key.
2. **Unauthenticated LAN relay & no TLS:** Go relay has no client auth, TLS, or signed prekey directory.
3. **No forward secrecy / Double Ratchet:** Compromising a layer's static private identity key may expose previously captured messages encrypted to that identity.
4. **Cross-layer write race:** `MessengerBridgeImpl` dispatches IO coroutines without a bridge-level session mutex around lock/shred transitions.
5. **Runtime string immutability:** JVM/Kotlin and Dart immutable `String` values and GC copies cannot be guaranteed zeroized.
6. **No independent third-party audit.**
