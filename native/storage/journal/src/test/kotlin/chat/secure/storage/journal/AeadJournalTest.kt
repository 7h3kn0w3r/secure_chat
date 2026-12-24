package chat.secure.storage.journal

import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Section 6 test battery for the AEAD journal, plus vault-header unit
 * tests. Design: docs/security/aead-journal-design.md (Section 7 table =
 * these tests, in order).
 *
 * Battery results from the pre-reset run are recorded in the design doc.
 * These sources are post-reset reconstructions; re-run on a JVM with the
 * pinned dependencies (module README) before relying on them further.
 *
 * Argon2id runs with reduced cost parameters here (8 MiB / t=1) to keep the
 * suite fast; production parameters live in VaultHeader and are exercised
 * in one test below.
 */
class AeadJournalTest {

    private lateinit var tmp: File
    private val journals = ArrayList<AeadJournal>()

    private val testMemKib = 8 * 1024
    private val testIter = 1

    @Before
    fun setUp() {
        tmp = Files.createTempDirectory("scj-test").toFile()
    }

    @After
    fun tearDown() {
        journals.forEach { runCatching { it.close() } }
        tmp.deleteRecursively()
    }

    private fun newJournal(name: String): AeadJournal.CreateResult {
        val r = AeadJournal.createNew(File(tmp, name))
        journals.add(r.journal)
        return r
    }

    private fun AeadJournal.fileOf(): File = this.filePath

    private fun payloadOf(size: Int, seed: Int): ByteArray =
        ByteArray(size) { ((seed * 31 + it * 7) and 0xFF).toByte() }

    private fun readBlock(f: File, pos: Long): ByteArray {
        val b = ByteArray(AeadJournal.BLOCK_SIZE)
        RandomAccessFile(f, "r").use {
            it.seek(AeadJournal.HEADER_SIZE + pos * AeadJournal.BLOCK_SIZE)
            it.readFully(b)
        }
        return b
    }

    private fun writeBlock(f: File, pos: Long, block: ByteArray) {
        RandomAccessFile(f, "rw").use {
            it.seek(AeadJournal.HEADER_SIZE + pos * AeadJournal.BLOCK_SIZE)
            it.write(block)
        }
    }

    // ---- 1. torn write ------------------------------------------------------

    @Test
    fun tornWrite_recoverToLastValid() {
        val (j, _) = newJournal("torn.journal")
        repeat(5) { j.append(RecordType.DATA, payloadOf(256, it)) }
        // Simulate a torn write: corrupt the tail half of block 2.
        RandomAccessFile(j.fileOf(), "rw").use {
            it.seek(AeadJournal.HEADER_SIZE + 2L * AeadJournal.BLOCK_SIZE + 512)
            it.write(CryptoPrimitives.randomBytes(2048))
        }
        val st = j.readAllWithStatus()
        assertEquals(listOf(0L, 1L), st.records.map { it.seq })
        assertEquals(2L, st.stoppedAtPosition)
        assertEquals("MAC", st.stopReason)
    }

    // ---- 2. bit flip --------------------------------------------------------

    @Test
    fun bitFlip_stopAtFirstInvalid() {
        val (j, _) = newJournal("bitflip.journal")
        repeat(3) { j.append(RecordType.DATA, payloadOf(64, it)) }
        val f = j.fileOf()
        val pos = AeadJournal.HEADER_SIZE + 1L * AeadJournal.BLOCK_SIZE + AeadJournal.BLOCK_SIZE - 1
        RandomAccessFile(f, "rw").use {
            it.seek(pos)
            val b = it.read()
            it.seek(pos)
            it.write(b.toInt() xor 0x01)
        }
        val st = j.readAllWithStatus()
        assertEquals(listOf(0L), st.records.map { it.seq })
        assertEquals(1L, st.stoppedAtPosition)
        assertEquals("MAC", st.stopReason)
    }

    // ---- 3. truncation ------------------------------------------------------

    @Test
    fun truncation_stopCleanly() {
        val (j, _) = newJournal("trunc.journal")
        repeat(3) { j.append(RecordType.DATA, payloadOf(64, it)) }
        RandomAccessFile(j.fileOf(), "rw").use {
            it.setLength(AeadJournal.HEADER_SIZE + 2L * AeadJournal.BLOCK_SIZE + 100)
        }
        val st = j.readAllWithStatus()
        assertEquals(listOf(0L, 1L), st.records.map { it.seq })
        assertEquals("EOF", st.stopReason)
    }

    // ---- 4. replay (duplicate seq) ------------------------------------------

    @Test
    fun replay_duplicateSeqRejected() {
        val (j, _) = newJournal("replay.journal")
        repeat(3) { j.append(RecordType.DATA, payloadOf(64, it)) }
        // Replay: copy block seq=1 to the position after the last record.
        writeBlock(j.fileOf(), 3, readBlock(j.fileOf(), 1))

        val st = j.readAllWithStatus()
        // The replayed block is NOT returned; the scan stops at position 3.
        assertEquals(listOf(0L, 1L, 2L), st.records.map { it.seq })
        assertEquals(3L, st.stoppedAtPosition)
        assertEquals("SEQ_MISMATCH", st.stopReason)
        assertEquals(3L, j.nextSeq) // next append overwrites the replayed block
    }

    // ---- 5. reorder ---------------------------------------------------------

    @Test
    fun reorder_seqGapRejected() {
        val (j, _) = newJournal("reorder.journal")
        repeat(3) { j.append(RecordType.DATA, payloadOf(64, it)) }
        // Swap blocks 1 and 2 (both individually valid; sequence broken).
        val b1 = readBlock(j.fileOf(), 1)
        val b2 = readBlock(j.fileOf(), 2)
        writeBlock(j.fileOf(), 1, b2)
        writeBlock(j.fileOf(), 2, b1)

        val st = j.readAllWithStatus()
        assertEquals(listOf(0L), st.records.map { it.seq })
        assertEquals(1L, st.stoppedAtPosition)
        assertEquals("SEQ_MISMATCH", st.stopReason)
    }

    // ---- 6. cross-region transplant -----------------------------------------

    @Test
    fun crossRegionTransplant_rejected() {
        val (a, _) = newJournal("a.journal")
        val (b, _) = newJournal("b.journal")
        repeat(3) { a.append(RecordType.DATA, payloadOf(64, it)) }
        repeat(3) { b.append(RecordType.DATA, payloadOf(64, 100 + it)) }
        // Transplant region B's block 1 into A's file at the next position.
        writeBlock(a.fileOf(), 3, readBlock(b.fileOf(), 1))

        val st = a.readAllWithStatus()
        assertEquals(listOf(0L, 1L, 2L), st.records.map { it.seq })
        assertEquals(3L, st.stoppedAtPosition)
        assertEquals("MAC", st.stopReason) // regionId + MasterKey both differ
        // Note: the same-MK/same-region transplant cannot occur through the
        // public API — keys are generated internally per region (re-provision
        // invariant); this test covers the reachable attacker path.
    }

    // ---- 7. entropy completion ----------------------------------------------

    /** Chi-square over byte frequencies; |z| < 4 vs chi2(255 df). */
    private fun chiSquareZ(sample: ByteArray): Double {
        val counts = IntArray(256)
        sample.forEach { counts[it.toInt() and 0xFF]++ }
        val n = sample.size.toDouble()
        val expected = n / 256.0
        val chi = counts.sumOf { (it - expected) * (it - expected) / expected }
        val df = 255.0
        return (chi - df) / Math.sqrt(2.0 * df)
    }

    @Test
    fun entropyCompletion_shreddedMatchesNeverUsed() {
        // Never-used region: pure random fill (what a fresh container has).
        val neverUsed = File(tmp, "never.bin")
        RandomAccessFile(neverUsed, "rw").use { raf ->
            raf.setLength(256 * 1024)
            val chunk = ByteArray(64 * 1024)
            var off = 0L
            while (off < 256 * 1024) {
                CryptoPrimitives.randomBytes(chunk.size).copyInto(chunk)
                raf.seek(off)
                raf.write(chunk)
                off += chunk.size
            }
        }
        // Used region: real journal with structured payloads, then shredded.
        val (j, mk) = newJournal("used.journal")
        val originalMasterKey = mk.copyOf()
        repeat(20) { j.append(RecordType.DATA, payloadOf(1024, it)) }
        j.cryptoShred()

        fun sample(f: File): ByteArray =
            RandomAccessFile(f, "r").use {
                val b = ByteArray(128 * 1024)
                it.readFully(b)
                b
            }
        val zNever = chiSquareZ(sample(neverUsed))
        val zShredded = chiSquareZ(sample(j.fileOf()))
        assertTrue("never-used not uniform: z=$zNever", Math.abs(zNever) < 4.0)
        assertTrue("shredded not uniform: z=$zShredded", Math.abs(zShredded) < 4.0)
        // The exact original key (not an unrelated random key) can no longer open the shredded journal.
        try {
            val reopened = AeadJournal.openExisting(j.fileOf(), originalMasterKey)
            journals.add(reopened)
            fail("shredded journal must not open with its original master key")
        } catch (e: JournalOpenException) {
            // expected — and indistinguishable from "no journal at all"
        } finally {
            CryptoPrimitives.zeroize(originalMasterKey)
            CryptoPrimitives.zeroize(mk)
        }
    }

    // ---- 8. fuzz ------------------------------------------------------------

    @Test
    fun fuzz_randomCorruption_safe() {
        val rng = kotlin.random.Random(0x0FC71)
        repeat(300) { iter ->
            val file = File(tmp, "fuzz-$iter.journal")
            val (j, _) = AeadJournal.createNew(file)
            journals.add(j)
            val written = ArrayList<ByteArray>()
            repeat(4) { k ->
                val p = payloadOf(1 + rng.nextInt(512), k)
                written.add(p)
                j.append(RecordType.DATA, p)
            }
            // Random corruption at a random offset/length.
            RandomAccessFile(file, "rw").use { raf ->
                raf.seek(rng.nextLong(raf.length() - 1))
                raf.write(ByteArray(1 + rng.nextInt(64)) { rng.nextInt(256).toByte() })
            }
            try {
                val st = j.readAllWithStatus()
                // Every returned record must be one we wrote (MAC-verified).
                st.records.forEach { r ->
                    assertTrue("foreign plaintext returned", written.any { it.contentEquals(r.payload) })
                }
            } catch (e: JournalException) {
                // allowed: structured failure types only
            }
            try {
                j.verifyChain()
            } catch (e: ChainVerificationException) {
                // allowed
            }
            try {
                j.append(RecordType.DATA, payloadOf(8, iter))
            } catch (e: JournalException) {
                // allowed
            }
            // Any other exception type propagates and fails the test.
        }
    }

    // ---- 9. reprovision -----------------------------------------------------

    @Test
    fun reprovision_freshKeyAndSeqReset() {
        val (j, oldMk) = newJournal("repro.journal")
        val oldFp = j.masterKeyFingerprint()
        repeat(3) { j.append(RecordType.DATA, payloadOf(64, it)) }
        assertEquals(3L, j.nextSeq)

        j.reprovision()

        assertNotEquals(oldFp, j.masterKeyFingerprint())
        assertEquals(0L, j.nextSeq)
        j.append(RecordType.DATA, payloadOf(64, 99))
        val st = j.readAllWithStatus()
        assertEquals(listOf(0L), st.records.map { it.seq })

        // The OLD master key can no longer open the region.
        try {
            val reopened = AeadJournal.openExisting(j.fileOf(), oldMk)
            journals.add(reopened)
            fail("old key must not open a re-provisioned region")
        } catch (e: JournalOpenException) { /* expected */ }
    }

    // ---- 10. master-key reuse: no API path ----------------------------------

    @Test
    fun masterKeyReuse_noApiPathAndFreshKeys() {
        // API shape (enforced by compilation): createNew(File, ByteArray)
        // and reprovision() take NO key material — the only ByteArray
        // parameter of createNew is the region id. Adding a key-taking
        // overload must update this test and the design doc's invariant.
        val (j, _) = newJournal("reuse.journal")
        val fps = ArrayList<ByteArray>()
        fps.add(j.masterKeyFingerprint())
        repeat(5) {
            j.reprovision()
            val fp = j.masterKeyFingerprint()
            fps.forEach { old -> assertTrue("key reuse detected", !old.contentEquals(fp)) }
            fps.add(fp)
        }
        assertEquals(6, fps.size)
    }

    // ---- 11. message cap ----------------------------------------------------

    @Test
    fun messageCap_enforced() {
        val (j, _) = newJournal("cap.journal")
        try {
            j.append(RecordType.DATA, payloadOf(AeadJournal.MAX_MESSAGE_BYTES + 1, 1))
            fail("oversized record must be rejected")
        } catch (e: MessageTooLargeException) { /* expected */ }
        // Exactly at the cap is fine.
        j.append(RecordType.DATA, payloadOf(AeadJournal.MAX_MESSAGE_BYTES, 2))
        assertEquals(1L, j.nextSeq)
    }

    // ---- 12. snapshot chain -------------------------------------------------

    @Test
    fun snapshot_chainTamperDetected() {
        val (j, _) = newJournal("chain.journal")
        j.snapshot("snap-1".toByteArray())
        j.append(RecordType.DATA, "d1".toByteArray())
        j.snapshot("snap-2".toByteArray())
        j.verifyChain() // intact chain verifies

        // Tamper INSIDE the sealed area of the FIRST snapshot record
        // (offset 28 + 20 lands within ciphertext||tag for a 39-byte payload).
        val f = j.fileOf()
        val at = AeadJournal.HEADER_SIZE + 0L * AeadJournal.BLOCK_SIZE + 28 + 20
        RandomAccessFile(f, "rw").use {
            it.seek(at)
            val b = it.read()
            it.seek(at)
            it.write(b.toInt() xor 0xFF)
        }
        try {
            j.verifyChain()
            fail("tampered snapshot must not verify")
        } catch (e: ChainVerificationException) { /* expected */ }
    }

    // ---- vault header unit tests --------------------------------------------

    @Test
    fun vault_slotRoundtripBothDatasets_and_indistinguishableFailure() {
        val container = File(tmp, "vault.bin")
        VaultHeader.createContainer(container, VAULT_TEST_SIZE)
        val mkA = VaultHeader.provisionSlot(container, 0, "correct horse".toCharArray(), testMemKib, testIter)
        val mkB = VaultHeader.provisionSlot(container, 1, "battery staple".toCharArray(), testMemKib, testIter)

        val rA = VaultHeader.tryUnlock(container, "correct horse".toCharArray(), testMemKib, testIter)
        val rB = VaultHeader.tryUnlock(container, "battery staple".toCharArray(), testMemKib, testIter)
        val rWrong = VaultHeader.tryUnlock(container, "wrong pass".toCharArray(), testMemKib, testIter)

        assertTrue(rA is VaultHeader.UnlockResult.Dataset && rA.slotIndex == 0)
        assertTrue(rB is VaultHeader.UnlockResult.Dataset && rB.slotIndex == 1)
        assertTrue(mkA.contentEquals((rA as VaultHeader.UnlockResult.Dataset).masterKey))
        assertTrue(mkB.contentEquals((rB as VaultHeader.UnlockResult.Dataset).masterKey))
        // Wrong passphrase == no such layer: same NoMatch, no extra signal.
        assertEquals(VaultHeader.UnlockResult.NoMatch, rWrong)
        // Same indistinguishable NoMatch when the second slot was never
        // provisioned at all.
        val single = File(tmp, "vault-single.bin")
        VaultHeader.createContainer(single, VAULT_TEST_SIZE)
        VaultHeader.provisionSlot(single, 0, "only".toCharArray(), testMemKib, testIter)
        assertEquals(
            VaultHeader.UnlockResult.NoMatch,
            VaultHeader.tryUnlock(single, "only-x".toCharArray(), testMemKib, testIter),
        )
    }

    @Test
    fun vault_shredSlotKillsAccess() {
        val container = File(tmp, "vault2.bin")
        VaultHeader.createContainer(container, VAULT_TEST_SIZE)
        VaultHeader.provisionSlot(container, 1, "target".toCharArray(), testMemKib, testIter)
        // Before shred: correct passphrase opens the dataset.
        assertTrue(
            VaultHeader.tryUnlock(container, "target".toCharArray(), testMemKib, testIter)
                is VaultHeader.UnlockResult.Dataset,
        )
        VaultHeader.shredSlot(container, 1)
        // After shred: same passphrase yields the same NoMatch as anything
        // else — the dataset is underivable.
        assertEquals(
            VaultHeader.UnlockResult.NoMatch,
            VaultHeader.tryUnlock(container, "target".toCharArray(), testMemKib, testIter),
        )
    }

    @Test
    fun vault_productionArgon2ParametersSmoke() {
        // One provision+unlock at production cost (64 MiB, t=3) to prove the
        // parameters function; runtime is dominated by Argon2id (~1-2 s JVM).
        val container = File(tmp, "vault3.bin")
        VaultHeader.createContainer(container, VAULT_TEST_SIZE)
        VaultHeader.provisionSlot(container, 0, "prod".toCharArray()) // production params
        assertTrue(
            VaultHeader.tryUnlock(container, "prod".toCharArray()) is VaultHeader.UnlockResult.Dataset,
        )
    }

    @Test
    fun openExisting_validMasterKeyReopens_and_wrongKeyRejected() {
        val f = File(tmp, "reopen.journal")
        val created = AeadJournal.createNew(f)
        created.journal.append(RecordType.DATA, "first".toByteArray())
        created.journal.append(RecordType.DATA, "second".toByteArray())
        val mk = created.masterKey.copyOf()
        created.journal.close()

        // Valid key must reopen cleanly and restore exact records + nextSeq
        val reopened = AeadJournal.openExisting(f, mk)
        journals.add(reopened)
        val records = reopened.readAll()
        assertEquals(2, records.size)
        assertEquals("first", String(records[0].payload))
        assertEquals("second", String(records[1].payload))
        assertEquals(2L, reopened.nextSeq)

        // Appending after reopen preserves monotonic sequence without nonce reuse
        val seq2 = reopened.append(RecordType.DATA, "third".toByteArray())
        assertEquals(2L, seq2)

        // Wrong key must still fail with JournalOpenException
        val wrongKey = CryptoPrimitives.randomBytes(32)
        try {
            AeadJournal.openExisting(f, wrongKey)
            fail("wrong key must not open journal")
        } catch (_: JournalOpenException) { /* expected */ }
    }

    @Test
    fun zeroize_charArrayClearsAndHandlesNull() {
        CryptoPrimitives.zeroize(null as CharArray?)
        val chars = "super-secret-passphrase".toCharArray()
        CryptoPrimitives.zeroize(chars)
        assertTrue("All chars must be zeroed", chars.all { it == '\u0000' })
    }

    companion object {
        const val VAULT_TEST_SIZE = 1024L * 1024
    }
}
