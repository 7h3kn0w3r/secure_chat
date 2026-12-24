package chat.secure.messenger

import chat.secure.storage.journal.CryptoPrimitives
import org.bouncycastle.math.ec.rfc7748.X25519
import java.security.SecureRandom

/**
 * SignalProtocolAdapter — X25519 + HKDF-SHA256 + AES-256-GCM E2EE adapter.
 *
 * Private X25519 material is held in a caller-owned byte array so this class
 * can best-effort zeroize it on lock/shred. Bouncy Castle's
 * X25519PrivateKeyParameters is immutable and does not expose destroy(), so
 * retaining that object would leave an unzeroizable private-key copy.
 */
class SignalProtocolAdapter(identitySeed: ByteArray) {
    private val privateKeyBytes: ByteArray
    private val publicKeyBytes: ByteArray
    private val ownFingerprint: String
    private val peerPublicKeys = mutableMapOf<String, ByteArray>()
    private var nextSeq: Long = 1
    private var destroyed: Boolean = false

    init {
        require(identitySeed.size == X25519.SCALAR_SIZE) { "Identity seed must be 32 bytes" }
        val derived = CryptoPrimitives.hkdfSha256(
            identitySeed,
            ByteArray(0),
            "sc-e2ee/identity-x25519/v1".toByteArray(Charsets.UTF_8),
            X25519.SCALAR_SIZE
        )
        try {
            X25519.clampPrivateKey(derived)
            val pub = ByteArray(X25519.POINT_SIZE)
            X25519.generatePublicKey(derived, 0, pub, 0)
            privateKeyBytes = derived
            publicKeyBytes = pub
            ownFingerprint = CryptoPrimitives.sha256(pub)
                .joinToString("") { "%02x".format(it) }
            peerPublicKeys[ownFingerprint] = pub.copyOf()
        } catch (t: Throwable) {
            CryptoPrimitives.zeroize(derived)
            throw t
        }
    }

    @Synchronized
    fun getPublicIdentityFingerprint(): String = ownFingerprint

    @Synchronized
    fun getPublicKeyBytes(): ByteArray {
        checkNotDestroyed()
        return publicKeyBytes.copyOf()
    }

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
    fun hasPeerPublicKey(fingerprint: String): Boolean {
        checkNotDestroyed()
        return peerPublicKeys.containsKey(fingerprint)
    }

    /** Compute standard numeric safety number between two public identities. */
    @Synchronized
    fun computeSafetyNumber(peerPublicKey: ByteArray): String {
        checkNotDestroyed()
        val peerFingerprint = CryptoPrimitives.sha256(peerPublicKey)
            .joinToString("") { "%02x".format(it) }
        val (first, second) = if (ownFingerprint <= peerFingerprint) {
            publicKeyBytes to peerPublicKey
        } else {
            peerPublicKey to publicKeyBytes
        }
        val hash = CryptoPrimitives.sha256(first + second)
        return hash.take(15).map { "%02d".format((it.toInt() and 0xFF) % 100) }.joinToString(" ")
    }

    /**
     * Encrypt with a fresh ephemeral X25519 key, HKDF-SHA256, and AES-256-GCM.
     * Refuses to encrypt unless a verified public key is registered for the recipient.
     */
    @Synchronized
    fun encryptMessage(recipientFingerprint: String, plaintext: ByteArray): EncryptedEnvelope {
        checkNotDestroyed()
        val targetPubBytes = peerPublicKeys[recipientFingerprint]
            ?: throw IllegalStateException("Verified peer public key unavailable")
        val ephemeralPrivate = ByteArray(X25519.SCALAR_SIZE)
        val ephemeralPublic = ByteArray(X25519.POINT_SIZE)
        val sharedSecret = ByteArray(X25519.POINT_SIZE)
        var messageKey: ByteArray? = null
        try {
            X25519.generatePrivateKey(SecureRandom(), ephemeralPrivate)
            X25519.generatePublicKey(ephemeralPrivate, 0, ephemeralPublic, 0)
            check(
                X25519.calculateAgreement(
                    ephemeralPrivate, 0, targetPubBytes, 0, sharedSecret, 0
                )
            ) { "Invalid X25519 peer public key" }

            val derivedKey = CryptoPrimitives.hkdfSha256(
                sharedSecret,
                ephemeralPublic,
                "sc-e2ee/msg/v1".toByteArray(Charsets.UTF_8),
                32
            )
            messageKey = derivedKey
            val seq = nextSeq++
            val nonce = CryptoPrimitives.randomBytes(12)
            val aad = "$ownFingerprint:$recipientFingerprint:$seq".toByteArray(Charsets.UTF_8)
            val ciphertext = try {
                CryptoPrimitives.aesGcmSeal(derivedKey, nonce, plaintext, aad)
            } finally {
                CryptoPrimitives.zeroize(aad)
            }

            return EncryptedEnvelope(
                senderFingerprint = ownFingerprint,
                recipientFingerprint = recipientFingerprint,
                sequence = seq,
                ephemeralPubKey = ephemeralPublic.copyOf(),
                nonce = nonce,
                ciphertext = ciphertext
            )
        } finally {
            CryptoPrimitives.zeroize(ephemeralPrivate)
            CryptoPrimitives.zeroize(sharedSecret)
            CryptoPrimitives.zeroize(messageKey)
        }
    }

    /** Decrypt an incoming envelope using this layer's private X25519 identity. */
    @Synchronized
    fun decryptMessage(envelope: EncryptedEnvelope): ByteArray {
        checkNotDestroyed()
        require(envelope.ephemeralPubKey.size == X25519.POINT_SIZE) {
            "X25519 ephemeral public key must be 32 bytes"
        }
        val sharedSecret = ByteArray(X25519.POINT_SIZE)
        var messageKey: ByteArray? = null
        try {
            check(
                X25519.calculateAgreement(
                    privateKeyBytes, 0, envelope.ephemeralPubKey, 0, sharedSecret, 0
                )
            ) { "Invalid X25519 ephemeral public key" }

            val derivedKey = CryptoPrimitives.hkdfSha256(
                sharedSecret,
                envelope.ephemeralPubKey,
                "sc-e2ee/msg/v1".toByteArray(Charsets.UTF_8),
                32
            )
            messageKey = derivedKey
            val aad = "${envelope.senderFingerprint}:${envelope.recipientFingerprint}:${envelope.sequence}"
                .toByteArray(Charsets.UTF_8)
            return try {
                CryptoPrimitives.aesGcmOpen(derivedKey, envelope.nonce, envelope.ciphertext, aad)
            } finally {
                CryptoPrimitives.zeroize(aad)
            }
        } finally {
            CryptoPrimitives.zeroize(sharedSecret)
            CryptoPrimitives.zeroize(messageKey)
        }
    }

    /**
     * Best-effort destruction on lock, application shutdown, or vault shred.
     * The JVM may retain prior copies until collection; this clears the
     * application-owned private scalar and cached public-key buffers.
     */
    @Synchronized
    fun destroy() {
        if (destroyed) return
        CryptoPrimitives.zeroize(privateKeyBytes)
        peerPublicKeys.values.forEach(CryptoPrimitives::zeroize)
        peerPublicKeys.clear()
        destroyed = true
    }

    private fun checkNotDestroyed() {
        check(!destroyed) { "Identity key has been destroyed" }
    }
}

data class EncryptedEnvelope(
    val senderFingerprint: String,
    val recipientFingerprint: String,
    val sequence: Long,
    val ephemeralPubKey: ByteArray,
    val nonce: ByteArray,
    val ciphertext: ByteArray
)
