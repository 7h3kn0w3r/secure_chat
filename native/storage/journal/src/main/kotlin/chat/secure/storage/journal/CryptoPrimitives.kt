package chat.secure.storage.journal

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Composition helpers over STANDARD JCA primitives only. No custom
 * cryptography here — HKDF-SHA256 (RFC 5869), AES-256-GCM, SHA-256,
 * SecureRandom. See docs/security/cryptography.md.
 */
object CryptoPrimitives {

    private val secureRandom = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { secureRandom.nextBytes(it) }

    /** Fill an existing caller-owned buffer without allocating another random array. */
    fun fillRandomBytes(destination: ByteArray) {
        secureRandom.nextBytes(destination)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** RFC 5869 HKDF with HMAC-SHA256 and explicit cleanup of intermediate buffers. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "invalid hkdf length $length" }
        val mac = Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        var prk: ByteArray? = null
        var t = ByteArray(0)
        val result = ByteArray(length)
        try {
            mac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
            val pseudoRandomKey = mac.doFinal(ikm)
            prk = pseudoRandomKey
            mac.init(SecretKeySpec(pseudoRandomKey, "HmacSHA256"))

            var offset = 0
            var counter = 1
            while (offset < length) {
                mac.reset()
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                val next = mac.doFinal()
                zeroize(t)
                t = next
                val count = minOf(t.size, length - offset)
                t.copyInto(result, offset, 0, count)
                offset += count
                counter++
            }
            return result
        } catch (e: Exception) {
            zeroize(result)
            throw e
        } finally {
            zeroize(prk)
            zeroize(t)
            if (salt.isEmpty()) zeroize(actualSalt)
        }
    }

    /** AES-256-GCM seal; returns ciphertext || tag (16 bytes). */
    fun aesGcmSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, aesKey(key), GCMParameterSpec(128, nonce))
        c.updateAAD(aad)
        return c.doFinal(plaintext)
    }

    /** AES-256-GCM open; input is ciphertext || tag. Throws AEADBadTagException on any mismatch. */
    fun aesGcmOpen(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, aesKey(key), GCMParameterSpec(128, nonce))
        c.updateAAD(aad)
        return c.doFinal(sealed)
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean =
        MessageDigest.isEqual(a, b)

    /**
     * Best-effort wipe for mutable byte buffers owned by this application.
     * JVM/JCA internals, immutable Strings, provider-owned key copies, and
     * garbage-collected runtime copies cannot be guaranteed to be erased.
     */
    fun zeroize(arr: ByteArray?) {
        if (arr != null) arr.fill(0)
    }

    /** Best-effort wipe for mutable char buffers owned by this application. */
    fun zeroize(arr: CharArray?) {
        if (arr != null) arr.fill('\u0000')
    }

    private fun aesKey(key: ByteArray): SecretKey {
        require(key.size == 32) { "AES-256 key must be 32 bytes" }
        return SecretKeySpec(key, "AES")
    }
}

/** Big-endian encoders used by the wire formats. */
object Be {
    fun u16(v: Int): ByteArray = byteArrayOf((v ushr 8).toByte(), v.toByte())
    fun u32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    fun u64(v: Long): ByteArray = ByteArray(8).also {
        for (i in 0 until 8) it[7 - i] = (v ushr (8 * i)).toByte()
    }

    fun readU16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    fun readU64(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
        return v
    }
}
