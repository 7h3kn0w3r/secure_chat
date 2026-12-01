package chat.secure.storage.journal

import java.io.File
import java.io.RandomAccessFile
import javax.crypto.AEADBadTagException

/**
 * AEAD journal — append-only, tamper-evident record store for a
 * hidden-volume data region (ADR-004). Format, invariants and the full
 * test battery: docs/security/aead-journal-design.md.
 *
 * SECURITY INVARIANT (design Section 4, binding): crypto-shred +
 * re-provision of a region ALWAYS generates a brand-new random MasterKey
 * and resets seq to 0. Therefore HKDF-derived RecordKey(seq) values never
 * repeat under one MasterKey across a region's whole history. There is NO
 * public API that accepts a caller-supplied MasterKey for a new or
 * re-provisioned region — any such path would be a GCM nonce-reuse defect
 * and a blocking correctness issue.
 */
sealed class JournalException(message: String) : Exception(message)

/** The ONLY exception thrown when opening a journal. Wrong key, absent
 *  journal, and garbage file are deliberately indistinguishable. */
class JournalOpenException : JournalException("no valid journal")

class MessageTooLargeException(size: Int) :
    JournalException("record payload $size exceeds MAX_MESSAGE_BYTES")

class ChainVerificationException(reason: String) :
    JournalException("snapshot chain verification failed: $reason")

enum class RecordType(val id: Int) {
    DATA(1), SNAPSHOT(2);

    companion object {
        fun fromId(id: Int): RecordType? = entries.firstOrNull { it.id == id }
    }
}

data class JournalRecord(val seq: Long, val type: RecordType, val payload: ByteArray)

/** Result of a sequential scan that stops at the first invalid block. */
data class ScanStatus(
    val records: List<JournalRecord>,
    val stoppedAtPosition: Long?,   // block position of first invalid block, null if all valid
    val stopReason: String,          // "EOF" | "MAC" | "SEQ_MISMATCH" | "FORMAT"
)

class AeadJournal private constructor(
    private val file: File,
    private var masterKey: ByteArray,   // 32 bytes; zeroized on close/shred/reprovision
    private val regionId: ByteArray,    // 16 bytes
) : AutoCloseable {

    companion object {
        const val MAGIC = "SCJ1"
        const val VERSION = 1
        const val HEADER_SIZE = 64
        const val BLOCK_SIZE = 4096
        const val NONCE_SIZE = 12
        const val TAG_SIZE = 16
        const val MAX_MESSAGE_BYTES = BLOCK_SIZE - 44 // 4052: seq8+type1+len2+resv5+nonce12+tag16

        /**
         * Create a new journal region. The MasterKey is generated HERE, from
         * the OS CSPRNG — never supplied by the caller (invariant above).
         * [CreateResult.masterKey] exists so the caller can wrap it into a
         * vault key-slot (VaultHeader) and must be zeroized immediately
         * afterwards.
         */
        fun createNew(path: File, regionId: ByteArray = CryptoPrimitives.randomBytes(16)): CreateResult {
            require(regionId.size == 16) { "regionId must be 16 bytes" }
            if (path.exists() && path.length() > 0) {
                throw IllegalStateException("refusing to create over non-empty file: $path")
            }
            val mk = CryptoPrimitives.randomBytes(32)
            writeHeader(path, mk, regionId)
            val j = AeadJournal(path, mk.copyOf(), regionId)
            return CreateResult(j, mk)
        }

        /** Open an existing journal with a MasterKey unwrapped from a vault slot. */
        fun openExisting(path: File, masterKey: ByteArray): AeadJournal {
            val j = AeadJournal(path, masterKey.copyOf(), readAndVerifyRegionId(path, masterKey))
            j.rescanAfterOpen()
            return j
        }

        // ---- header -----------------------------------------------------

        private fun headerKey(mk: ByteArray, regionId: ByteArray): ByteArray = CryptoPrimitives.hkdfSha256(
            mk, regionId, "sc-journal/header-key/v1".toByteArray(), 32,
        )

        private fun headerNonce(mk: ByteArray, regionId: ByteArray): ByteArray = CryptoPrimitives.hkdfSha256(
            mk, regionId, "sc-journal/header-nonce/v1".toByteArray(), NONCE_SIZE,
        )

        private fun writeHeader(path: File, mk: ByteArray, regionId: ByteArray) {
            val head = ByteArray(32)
            MAGIC.toByteArray().copyInto(head, 0)
            Be.u16(VERSION).copyInto(head, 4)
            Be.u16(HEADER_SIZE).copyInto(head, 6)
            regionId.copyInto(head, 8)
            Be.u32(BLOCK_SIZE).copyInto(head, 24)
            Be.u32(0).copyInto(head, 28) // flags
            val tag = CryptoPrimitives.aesGcmSeal(
                headerKey(mk, regionId), headerNonce(mk, regionId), ByteArray(0),
                "sc-journal/header/v1".toByteArray() + head,
            ) // 16-byte tag (empty plaintext, head authenticated as AAD per design Section 3)
            val reserved = CryptoPrimitives.randomBytes(16)
            RandomAccessFile(path, "rw").use { raf ->
                raf.setLength(0)
                raf.write(head)
                raf.write(tag)
                raf.write(reserved)
                raf.fd.sync()
            }
        }

        private fun readAndVerifyRegionId(path: File, mk: ByteArray): ByteArray {
            try {
                RandomAccessFile(path, "r").use { raf ->
                    if (raf.length() < HEADER_SIZE) throw JournalOpenException()
                    val head = ByteArray(32)
                    raf.readFully(head)
                    val tag = ByteArray(TAG_SIZE)
                    raf.readFully(tag)
                    val regionId = head.copyOfRange(8, 24)
                    val expectTag = CryptoPrimitives.aesGcmSeal(
                        headerKey(mk, regionId), headerNonce(mk, regionId), ByteArray(0),
                        "sc-journal/header/v1".toByteArray() + head,
                    )
                    if (!CryptoPrimitives.constantTimeEquals(tag, expectTag)) throw JournalOpenException()
                    if (!MAGIC.toByteArray().contentEquals(head.copyOfRange(0, 4))) throw JournalOpenException()
                    if (Be.readU16(head, 4) != VERSION) throw JournalOpenException()
                    return regionId
                }
            } catch (e: JournalOpenException) {
                throw e
            } catch (e: Exception) {
                throw JournalOpenException()
            }
        }

        // ---- record crypto ----------------------------------------------

        private fun recordKey(mk: ByteArray, regionId: ByteArray, seq: Long, type: RecordType): ByteArray =
            CryptoPrimitives.hkdfSha256(
                mk, regionId,
                "sc-journal/record-key/v1".toByteArray() + Be.u64(seq) + byteArrayOf(type.id.toByte()), 32,
            )

        private fun recordNonce(mk: ByteArray, regionId: ByteArray, seq: Long): ByteArray =
            CryptoPrimitives.hkdfSha256(
                mk, regionId, "sc-journal/record-nonce/v1".toByteArray() + Be.u64(seq), NONCE_SIZE,
            )

        private fun recordAad(regionId: ByteArray, seq: Long, type: RecordType, len: Int): ByteArray =
            MAGIC.toByteArray() + Be.u16(VERSION) + regionId + Be.u64(seq) +
                byteArrayOf(type.id.toByte()) + Be.u16(len)
    }

    data class CreateResult(val journal: AeadJournal, val masterKey: ByteArray)

    /** Backing file — visible to the test source set (friend module) and
     *  to the vault integration; not part of the public API contract. */
    internal val filePath: File get() = file

    // ---- mutable state ---------------------------------------------------

    var nextSeq: Long = 0
        private set
    private var prevSnapshotDigest: ByteArray = CryptoPrimitives.sha256(regionId) // digest_0
    private var closed = false

    fun masterKeyFingerprint(): ByteArray = CryptoPrimitives.sha256(masterKey)

    // ---- write path ------------------------------------------------------

    /** Append one record; returns its sequence number. */
    fun append(type: RecordType, payload: ByteArray): Long {
        check(!closed)
        if (payload.size > MAX_MESSAGE_BYTES) throw MessageTooLargeException(payload.size)
        val seq = nextSeq
        val paddedPlaintext = ByteArray(MAX_MESSAGE_BYTES)
        payload.copyInto(paddedPlaintext, 0)
        val sealed = CryptoPrimitives.aesGcmSeal(
            recordKey(masterKey, regionId, seq, type),
            recordNonce(masterKey, regionId, seq),
            paddedPlaintext,
            recordAad(regionId, seq, type, payload.size),
        )
        val block = ByteArray(BLOCK_SIZE)
        Be.u64(seq).copyInto(block, 0)
        block[8] = type.id.toByte()
        Be.u16(payload.size).copyInto(block, 9)
        // bytes 11..15 reserved (zero)
        recordNonce(masterKey, regionId, seq).copyInto(block, 16)
        sealed.copyInto(block, 28)
        RandomAccessFile(file, "rw").use { raf ->
            raf.seek(HEADER_SIZE + seq * BLOCK_SIZE)
            raf.write(block)
            raf.fd.sync()
        }
        nextSeq = seq + 1
        return seq
    }

    /** Append a SNAPSHOT record chained to all previous snapshots (design Section 6). */
    fun snapshot(payload: ByteArray): Long {
        val digest = CryptoPrimitives.sha256(prevSnapshotDigest + payload)
        val seq = append(RecordType.SNAPSHOT, digest + payload)
        prevSnapshotDigest = digest
        return seq
    }

    // ---- read path -------------------------------------------------------

    /**
     * Sequential scan that STOPS at the first invalid block (torn write,
     * bit flip, truncation, duplicate/reordered seq). Everything from the
     * first invalid block on is discarded — never returned, never trusted.
     */
    fun readAllWithStatus(): ScanStatus {
        check(!closed)
        val records = ArrayList<JournalRecord>()
        val fileLen = file.length()
        var pos = 0L
        var chainDigest = CryptoPrimitives.sha256(regionId)
        while (HEADER_SIZE + (pos + 1) * BLOCK_SIZE <= fileLen) {
            val block = ByteArray(BLOCK_SIZE)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(HEADER_SIZE + pos * BLOCK_SIZE)
                raf.readFully(block)
            }
            val seq = Be.readU64(block, 0)
            val type = RecordType.fromId(block[8].toInt() and 0xFF)
            val len = Be.readU16(block, 9)
            if (type == null || len > MAX_MESSAGE_BYTES) {
                return ScanStatus(records, pos, "FORMAT")
            }
            val sealed = block.copyOfRange(28, BLOCK_SIZE)
            val decrypted = try {
                CryptoPrimitives.aesGcmOpen(
                    recordKey(masterKey, regionId, seq, type),
                    block.copyOfRange(16, 28),
                    sealed,
                    recordAad(regionId, seq, type, len),
                )
            } catch (e: AEADBadTagException) {
                return ScanStatus(records, pos, "MAC")
            }
            val payload = decrypted.copyOfRange(0, len)
            if (seq != pos) {
                return ScanStatus(records, pos, "SEQ_MISMATCH")
            }
            if (type == RecordType.SNAPSHOT && payload.size >= 32) {
                val expect = CryptoPrimitives.sha256(chainDigest + payload.copyOfRange(32, payload.size))
                if (!CryptoPrimitives.constantTimeEquals(expect, payload.copyOfRange(0, 32))) {
                    return ScanStatus(records, pos, "CHAIN")
                }
                chainDigest = payload.copyOfRange(0, 32)
            }
            records.add(JournalRecord(seq, type, payload))
            pos++
        }
        return ScanStatus(records, null, "EOF")
    }

    fun readAll(): List<JournalRecord> = readAllWithStatus().records

    /**
     * Assert the journal is fully intact AND its SNAPSHOT digest chain
     * verifies. Any scan stop (MAC, FORMAT, SEQ_MISMATCH, CHAIN) means
     * integrity is broken and throws — chain verification is an
     * all-or-nothing check, unlike the tolerant read path.
     */
    fun verifyChain() {
        val st = readAllWithStatus()
        if (st.stopReason != "EOF") {
            throw ChainVerificationException(
                "journal integrity broken at block ${st.stoppedAtPosition} (${st.stopReason})",
            )
        }
    }

    private fun rescanAfterOpen() {
        val st = readAllWithStatus()
        nextSeq = st.records.size.toLong()
        st.records.lastOrNull { it.type == RecordType.SNAPSHOT }?.let {
            prevSnapshotDigest = it.payload.copyOfRange(0, 32)
        }
    }

    // ---- lifecycle -------------------------------------------------------

    /**
     * Re-provision this region: brand-new random MasterKey, seq reset to 0,
     * header rewritten. Enforces the re-provision invariant (class KDoc):
     * if the fresh key's fingerprint ever compared equal to the old one, it
     * is regenerated — MasterKey reuse across provisions cannot occur.
     */
    fun reprovision() {
        check(!closed)
        val oldFp = masterKeyFingerprint()
        var fresh = CryptoPrimitives.randomBytes(32)
        while (CryptoPrimitives.constantTimeEquals(CryptoPrimitives.sha256(fresh), oldFp)) {
            fresh = CryptoPrimitives.randomBytes(32)
        }
        CryptoPrimitives.zeroize(masterKey)
        masterKey = fresh
        nextSeq = 0
        prevSnapshotDigest = CryptoPrimitives.sha256(regionId)
        writeHeader(file, masterKey, regionId)
    }

    /**
     * Crypto-shred (ADR-004 Section "Crypto-shredding" + design Section 5):
     * zeroize the in-memory MasterKey, then overwrite the ENTIRE file —
     * header and blocks — with fresh CSPRNG bytes (entropy completion), so
     * a used-then-shredded region is statistically indistinguishable from a
     * never-used one. Flash-remnant caveat documented in ADR-004.
     */
    fun cryptoShred() {
        check(!closed)
        CryptoPrimitives.zeroize(masterKey)
        RandomAccessFile(file, "rw").use { raf ->
            val len = maxOf(raf.length(), 128 * 1024L)
            raf.setLength(len)
            raf.seek(0)
            var written = 0L
            val chunk = ByteArray(64 * 1024)
            while (written < len) {
                CryptoPrimitives.randomBytes(chunk.size).copyInto(chunk)
                val toWrite = minOf(chunk.size.toLong(), len - written).toInt()
                raf.write(chunk, 0, toWrite)
                written += toWrite
            }
            raf.fd.sync()
        }
        closed = true
    }

    override fun close() {
        if (!closed) {
            CryptoPrimitives.zeroize(masterKey)
            closed = true
        }
    }
}
