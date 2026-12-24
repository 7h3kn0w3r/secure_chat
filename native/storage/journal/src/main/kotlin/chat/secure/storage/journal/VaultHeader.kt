package chat.secure.storage.journal

import java.io.File
import java.io.RandomAccessFile
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * Vault header: the fixed-size, random-filled container header of the
 * hidden volume (ADR-004). Two key slots, identical size and entropy
 * profile. Slot content:
 *
 *   salt(16) + nonce(12) + AES-256-GCM(KEK, nonce, MasterKey, aad)(32+16)
 *
 * KEK = Argon2id(passphrase, salt, m=64MiB, t=3, p=1, out=32).
 *
 * Unlock tries every slot; a wrong passphrase and "no such layer" are the
 * same outcome (NoMatch) by construction — there is no signal that a
 * second dataset exists.
 *
 * Header layout (256 bytes total): magic "SCV1"(4) + version(2) +
 * containerSize(8) + slotA(76) + slotB(76) + random padding(90). A fresh
 * container is random-filled EVERYWHERE, including the slot areas, so an
 * unprovisioned slot is indistinguishable from a provisioned one.
 */
object VaultHeader {

    const val VAULT_HEADER_SIZE = 256
    const val SLOT_SIZE = 76
    const val SLOT_COUNT = 2
    private val MAGIC = "SCV1".toByteArray()
    private const val VERSION = 1

    // Mobile-calibrated defaults; on-device benchmarking is deferred (see
    // docs/future-work.md). These are the production parameters.
    const val ARGON2_MEMORY_KIB = 65_536
    const val ARGON2_ITERATIONS = 3
    const val ARGON2_PARALLELISM = 1

    /** Slot offsets within the header. */
    private fun slotOffset(slotIndex: Int): Int {
        require(slotIndex in 0 until SLOT_COUNT)
        return 4 + 2 + 8 + slotIndex * SLOT_SIZE
    }

    /** Create a container file of [sizeBytes], entirely random-filled. */
    fun createContainer(path: File, sizeBytes: Long) {
        require(sizeBytes >= VAULT_HEADER_SIZE)
        RandomAccessFile(path, "rw").use { raf ->
            raf.setLength(0)
            val head = CryptoPrimitives.randomBytes(VAULT_HEADER_SIZE)
            MAGIC.copyInto(head, 0)
            Be.u16(VERSION).copyInto(head, 4)
            Be.u32((sizeBytes ushr 32).toInt()).copyInto(head, 6)
            Be.u32((sizeBytes and 0xFFFFFFFF).toInt()).copyInto(head, 10)
            raf.write(head)
            var written = VAULT_HEADER_SIZE.toLong()
            val chunk = ByteArray(64 * 1024)
            while (written < sizeBytes) {
                CryptoPrimitives.randomBytes(chunk.size).copyInto(chunk)
                raf.write(chunk, 0, minOf(chunk.size.toLong(), sizeBytes - written).toInt())
                written += chunk.size
            }
            raf.fd.sync()
        }
    }

    /**
     * Provision a slot with a fresh, internally generated MasterKey wrapped
     * under [passphrase]. Returns the raw MasterKey so the caller can
     * immediately open the corresponding journal region; the caller MUST
     * zeroize it after use. (Key generation stays inside this module — the
     * caller never chooses key material.)
     */
    fun provisionSlot(
        path: File,
        slotIndex: Int,
        passphrase: CharArray,
        memoryKib: Int = ARGON2_MEMORY_KIB,
        iterations: Int = ARGON2_ITERATIONS,
    ): ByteArray {
        val salt = CryptoPrimitives.randomBytes(16)
        val nonce = CryptoPrimitives.randomBytes(12)
        val masterKey = CryptoPrimitives.randomBytes(32)
        val kek = argon2id(passphrase, salt, memoryKib, iterations)
        val aad = MAGIC + Be.u16(slotIndex) + Be.u16(VERSION)
        val sealed = try {
            CryptoPrimitives.aesGcmSeal(kek, nonce, masterKey, aad)
        } finally {
            CryptoPrimitives.zeroize(kek)
            CryptoPrimitives.zeroize(aad)
        }

        val slot = ByteArray(SLOT_SIZE)
        salt.copyInto(slot, 0)
        nonce.copyInto(slot, 16)
        sealed.copyInto(slot, 28)
        try {
            RandomAccessFile(path, "rw").use { raf ->
                raf.seek(slotOffset(slotIndex).toLong())
                raf.write(slot)
                raf.fd.sync()
            }
            return masterKey
        } catch (t: Throwable) {
            CryptoPrimitives.zeroize(masterKey)
            throw t
        } finally {
            CryptoPrimitives.zeroize(sealed)
        }
    }

    sealed class UnlockResult {
        data class Dataset(val slotIndex: Int, val masterKey: ByteArray) : UnlockResult()
        object NoMatch : UnlockResult()
    }

    /**
     * Try every slot with [passphrase]. Wrong passphrase and no-such-layer
     * both return [UnlockResult.NoMatch] — indistinguishable by design.
     */
    fun tryUnlock(
        path: File,
        passphrase: CharArray,
        memoryKib: Int = ARGON2_MEMORY_KIB,
        iterations: Int = ARGON2_ITERATIONS,
    ): UnlockResult {
        for (slot in 0 until SLOT_COUNT) {
            val blob = ByteArray(SLOT_SIZE)
            RandomAccessFile(path, "r").use { raf ->
                raf.seek(slotOffset(slot).toLong())
                raf.readFully(blob)
            }
            val salt = blob.copyOfRange(0, 16)
            val nonce = blob.copyOfRange(16, 28)
            val sealed = blob.copyOfRange(28, SLOT_SIZE)
            val kek = argon2id(passphrase, salt, memoryKib, iterations)
            try {
                val mk = CryptoPrimitives.aesGcmOpen(
                    kek, nonce, sealed, MAGIC + Be.u16(slot) + Be.u16(VERSION),
                )
                return UnlockResult.Dataset(slot, mk)
            } catch (e: javax.crypto.AEADBadTagException) {
                // wrong passphrase OR unprovisioned slot — same outcome
            } finally {
                CryptoPrimitives.zeroize(kek)
            }
        }
        return UnlockResult.NoMatch
    }

    /**
     * Crypto-shred one slot: overwrite exactly the slot's bytes with fresh
     * random bytes (entropy-matched, no recognizable pattern). The dataset
     * controlled by this slot becomes permanently underivable.
     */
    fun shredSlot(path: File, slotIndex: Int) {
        RandomAccessFile(path, "rw").use { raf ->
            raf.seek(slotOffset(slotIndex).toLong())
            raf.write(CryptoPrimitives.randomBytes(SLOT_SIZE))
            raf.fd.sync()
        }
    }

    private fun argon2id(passphrase: CharArray, salt: ByteArray, memoryKib: Int, iterations: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKib)
            .withParallelism(ARGON2_PARALLELISM)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val out = ByteArray(32)
        generator.generateBytes(passphrase, out)
        return out
    }
}
