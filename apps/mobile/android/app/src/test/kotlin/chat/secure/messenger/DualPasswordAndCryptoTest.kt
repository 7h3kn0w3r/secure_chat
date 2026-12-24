package chat.secure.messenger

import chat.secure.storage.journal.AeadJournal
import chat.secure.storage.journal.CryptoPrimitives
import chat.secure.storage.journal.JournalOpenException
import chat.secure.storage.journal.RecordType
import chat.secure.storage.journal.VaultHeader
import java.io.RandomAccessFile
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.AEADBadTagException

/**
 * Unit tests verifying the 3-Password DualVaultEngine and SignalProtocolAdapter:
 * 1. X25519 + HKDF-SHA256 + AES-256-GCM E2EE messaging & tamper rejection.
 * 2. Loopback self-test encryption.
 * 3. 3-Password core guarantee:
 *    - Password A opens Layer A (Primary / Real Data).
 *    - Password B opens Layer B (Normal Fake Data) WITHOUT erasing Layer A.
 *    - Password C (Critical) opens the SAME Layer B AND permanently shreds Layer A!
 *    - Both Password B and Password C continue opening Layer B afterward, while Password A fails forever.
 * 4. Optional wrong-password threshold auto-wipe.
 */
class DualPasswordAndCryptoTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private class InMemoryPolicyStore : DualVaultEngine.PolicyStore {
        private val bools = mutableMapOf<String, Boolean>()
        private val ints = mutableMapOf<String, Int>()
        override fun getBoolean(key: String, default: Boolean): Boolean = bools[key] ?: default
        override fun putBoolean(key: String, value: Boolean) { bools[key] = value }
        override fun getInt(key: String, default: Int): Int = ints[key] ?: default
        override fun putInt(key: String, value: Int) { ints[key] = value }
    }

    private fun newEngine(folderName: String): DualVaultEngine = DualVaultEngine(
        filesDir = tmp.newFolder(folderName),
        policyStore = InMemoryPolicyStore(),
        argonMemoryKib = 1024,
        argonIterations = 1
    )

    @Test
    fun `signal adapter encrypts decrypts across distinct identities and detects tampering`() {
        val alice = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val bob = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))

        assertNotEquals(alice.getPublicIdentityFingerprint(), bob.getPublicIdentityFingerprint())
        assertEquals(
            alice.computeSafetyNumber(bob.getPublicKeyBytes()),
            bob.computeSafetyNumber(alice.getPublicKeyBytes())
        )

        alice.registerPeerPublicKey(bob.getPublicIdentityFingerprint(), bob.getPublicKeyBytes())
        val secretText = "Layer A private message over direct relay"
        val env = alice.encryptMessage(
            bob.getPublicIdentityFingerprint(),
            secretText.toByteArray(Charsets.UTF_8)
        )

        assertEquals(secretText, String(bob.decryptMessage(env), Charsets.UTF_8))

        val tampered = env.ciphertext.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        var failed = false
        try {
            bob.decryptMessage(env.copy(ciphertext = tampered))
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Tampered ciphertext must throw AEADBadTagException", failed)
    }

    @Test
    fun `signal adapter supports loopback self-test encryption`() {
        val selfAdapter = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val msg = "Self-test encrypted echo"
        val env = selfAdapter.encryptMessage(
            selfAdapter.getPublicIdentityFingerprint(),
            msg.toByteArray(Charsets.UTF_8)
        )
        assertEquals(msg, String(selfAdapter.decryptMessage(env), Charsets.UTF_8))
    }

    @Test
    fun `destroyed adapter refuses further crypto operations`() {
        val adapter = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        adapter.destroy()
        try {
            adapter.encryptMessage(adapter.getPublicIdentityFingerprint(), ByteArray(1))
            fail("destroyed identity must not encrypt")
        } catch (_: IllegalStateException) {
            // expected
        }
        adapter.destroy()
    }

    @Test
    fun `three passwords - B preserves A, wrong typo preserves A, critical C opens B and permanently shreds A`() {
        val engine = newEngine("three-passwords")

        val setup = engine.setupVault(
            primaryPassphrase = "pass-A-real",
            secondaryPassphrase = "pass-B-fake-normal",
            criticalPassphrase = "pass-C-critical-wipe",
            wipeOnWrongEnabled = false,
            initialDecoyMessages = listOf("Cover chat 1")
        )
        assertTrue(setup is DualVaultEngine.UnlockOutcome.Unlocked && setup.slotIndex == 0)
        val fpA = engine.activeIdentityFingerprint()!!
        engine.appendRecord(RecordType.DATA, "REAL SECRET IN LAYER A".toByteArray())

        // Capture the actual Layer A journal key from its authenticated wrapped bundle.
        // The same key must not reopen journal_0.bin after the critical wipe.
        val headerUnlock = VaultHeader.tryUnlock(
            engine.vaultFile,
            "pass-A-real".toCharArray(),
            1024,
            1
        ) as VaultHeader.UnlockResult.Dataset
        val slotMk = headerUnlock.masterKey
        val wrappedBundle = ByteArray(DualVaultEngine.BUNDLE_BLOB_SIZE)
        val originalJournalKey: ByteArray
        try {
            RandomAccessFile(engine.vaultFile, "r").use { raf ->
                raf.seek(DualVaultEngine.WRAP_BASE_OFFSET)
                raf.readFully(wrappedBundle)
            }
            val wrapNonce = wrappedBundle.copyOfRange(0, 12)
            val wrappedCiphertext = wrappedBundle.copyOfRange(12, wrappedBundle.size)
            val unwrapped = try {
                CryptoPrimitives.aesGcmOpen(
                    slotMk,
                    wrapNonce,
                    wrappedCiphertext,
                    "slot0-bundle/v1".toByteArray(Charsets.UTF_8)
                )
            } finally {
                CryptoPrimitives.zeroize(wrapNonce)
                CryptoPrimitives.zeroize(wrappedCiphertext)
            }
            originalJournalKey = unwrapped.copyOfRange(0, DualVaultEngine.KEY_BYTES)
            CryptoPrimitives.zeroize(unwrapped)
        } finally {
            CryptoPrimitives.zeroize(slotMk)
            CryptoPrimitives.zeroize(wrappedBundle)
        }
        engine.lockVault()

        // 1. Typo (wrong password) does NOT wipe A when wipeOnWrongEnabled=false
        assertTrue(engine.unlockVault("typo-123") is DualVaultEngine.UnlockOutcome.Failed)

        // 2. Password B opens Layer B normally & preserves Layer A
        val resB = engine.unlockVault("pass-B-fake-normal") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, resB.slotIndex)
        val fpB = engine.activeIdentityFingerprint()!!
        assertNotEquals(fpA, fpB)
        engine.appendRecord(RecordType.DATA, "Normal fake message via B".toByteArray())
        engine.lockVault()

        // 3. Password A STILL opens Layer A intact after using Password B!
        val resA = engine.unlockVault("pass-A-real") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(0, resA.slotIndex)
        assertEquals(listOf("REAL SECRET IN LAYER A"), engine.readAllRecords().map { String(it) })
        engine.lockVault()

        // 4. CRITICAL Password C opens SAME Layer B AND PERMANENTLY WIPES Layer A!
        val resC = engine.unlockVault("pass-C-critical-wipe") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, resC.slotIndex)
        assertEquals(fpB, engine.activeIdentityFingerprint())
        val layerBMessages = engine.readAllRecords().map { String(it) }
        assertEquals(2, layerBMessages.size)
        assertTrue(layerBMessages[0].contains("Cover chat 1"))
        assertEquals("Normal fake message via B", layerBMessages[1])
        engine.lockVault()

        // 5. Password A MUST NOW FAIL PERMANENTLY (Layer A is destroyed)
        assertTrue(
            "Layer A must be unrecoverable after Critical Password C was used",
            engine.unlockVault("pass-A-real") is DualVaultEngine.UnlockOutcome.Failed
        )
        var journalAThrew = false
        try {
            AeadJournal.openExisting(engine.journalFile(0), originalJournalKey)
        } catch (_: JournalOpenException) {
            journalAThrew = true
        } finally {
            CryptoPrimitives.zeroize(originalJournalKey)
        }
        assertTrue("The original Layer A journal key must no longer open the wiped journal", journalAThrew)

        // 6. BOTH Password B and Password C STILL open Layer B with all fake data intact!
        val resBAfter = engine.unlockVault("pass-B-fake-normal") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, resBAfter.slotIndex)
        assertEquals(2, engine.readAllRecords().size)
        engine.lockVault()

        val resCAfter = engine.unlockVault("pass-C-critical-wipe") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, resCAfter.slotIndex)
        assertEquals(2, engine.readAllRecords().size)
        engine.lockVault()
    }

    @Test
    fun `successful layer B unlock resets wrong attempt counter`() {
        val engine = newEngine("wipe-threshold-layer-b-reset")
        engine.setupVault(
            primaryPassphrase = "real-3",
            secondaryPassphrase = "fake-3",
            criticalPassphrase = "crit-3",
            wipeOnWrongEnabled = true,
            wipeWrongThreshold = 3
        )
        engine.appendRecord(RecordType.DATA, "Secret 3".toByteArray())
        engine.lockVault()

        assertTrue(engine.unlockVault("bad-1") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("bad-2") is DualVaultEngine.UnlockOutcome.Failed)

        val decoy = engine.unlockVault("fake-3")
        assertTrue(decoy is DualVaultEngine.UnlockOutcome.Unlocked && decoy.slotIndex == 1)
        engine.lockVault()

        assertTrue(engine.unlockVault("bad-3") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("bad-4") is DualVaultEngine.UnlockOutcome.Failed)
        val primary = engine.unlockVault("real-3")
        assertTrue(primary is DualVaultEngine.UnlockOutcome.Unlocked && primary.slotIndex == 0)
        engine.lockVault()

        assertTrue(engine.unlockVault("bad-5") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("bad-6") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("bad-7") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("real-3") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("fake-3") is DualVaultEngine.UnlockOutcome.Unlocked)
        engine.lockVault()
        assertTrue(engine.unlockVault("crit-3") is DualVaultEngine.UnlockOutcome.Unlocked)
        engine.lockVault()
    }
}
