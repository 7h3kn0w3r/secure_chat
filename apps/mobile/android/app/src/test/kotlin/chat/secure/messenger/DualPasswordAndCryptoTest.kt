package chat.secure.messenger

import chat.secure.storage.journal.AeadJournal
import chat.secure.storage.journal.CryptoPrimitives
import chat.secure.storage.journal.JournalOpenException
import chat.secure.storage.journal.RecordType
import chat.secure.storage.journal.VaultHeader
import java.io.RandomAccessFile
import java.util.Base64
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

    @Test
    fun `signal adapter rejects peer public key whose sha256 does not match fingerprint`() {
        val alice = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val bob = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val mallory = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))

        var rejected = false
        try {
            alice.registerPeerPublicKey(bob.getPublicIdentityFingerprint(), mallory.getPublicKeyBytes())
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue("Mismatched peer public key must be rejected", rejected)
        assertFalse(alice.hasPeerPublicKey(bob.getPublicIdentityFingerprint()))
    }

    @Test
    fun `failed critical wipe looks exactly like a wrong password`() {
        val engine = newEngine("critical-wipe-failure")
        engine.setupVault(
            primaryPassphrase = "real-cw",
            secondaryPassphrase = "fake-cw",
            criticalPassphrase = "crit-cw"
        )
        engine.lockVault()

        val wrongOutcome = engine.unlockVault("definitely-wrong") as DualVaultEngine.UnlockOutcome.Failed

        // Replace journal_0.bin with a directory so RandomAccessFile("rw") fails deterministically
        val jf0 = engine.journalFile(0)
        assertTrue(jf0.delete())
        assertTrue(jf0.mkdir())

        val critFail = engine.unlockVault("crit-cw") as DualVaultEngine.UnlockOutcome.Failed
        assertEquals(wrongOutcome.message, critFail.message)
    }

    @Test
    fun `failed wrong-attempt policy wipe looks like wrong password and retries on next attempt`() {
        val store = InMemoryPolicyStore()
        val engine = DualVaultEngine(
            filesDir = tmp.newFolder("policy-wipe-retry"),
            policyStore = store,
            argonMemoryKib = 1024,
            argonIterations = 1
        )
        engine.setupVault(
            primaryPassphrase = "real-pr",
            secondaryPassphrase = "fake-pr",
            wipeOnWrongEnabled = true,
            wipeWrongThreshold = 2
        )
        engine.appendRecord(RecordType.DATA, "sensitive".toByteArray())
        engine.lockVault()

        // First wrong attempt increments counter to 1
        val f1 = engine.unlockVault("wrong-1") as DualVaultEngine.UnlockOutcome.Failed
        assertEquals("Invalid passphrase", f1.message)
        assertEquals(1, store.getInt("failed_unlock_attempts", -1))

        // Block journal_0.bin wipe by replacing it with a directory
        val jf0 = engine.journalFile(0)
        assertTrue(jf0.delete())
        assertTrue(jf0.mkdir())

        // Second wrong attempt hits threshold, wipe fails, returns same generic message, keeps counter >= threshold
        val f2 = engine.unlockVault("wrong-2") as DualVaultEngine.UnlockOutcome.Failed
        assertEquals("Invalid passphrase", f2.message)
        assertTrue(store.getInt("failed_unlock_attempts", 0) >= 2)

        // Restore journal_0.bin as a writable file; next wrong attempt must retry the wipe immediately
        assertTrue(jf0.delete())
        jf0.writeBytes(ByteArray(DualVaultEngine.DUMMY_JOURNAL_SIZE.toInt()) { 0x42 })
        val f3 = engine.unlockVault("wrong-3") as DualVaultEngine.UnlockOutcome.Failed
        assertEquals("Invalid passphrase", f3.message)
        assertEquals(0, store.getInt("failed_unlock_attempts", -1))

        // journal_0.bin should now be overwritten with CSPRNG bytes (not all 0x42)
        val afterBytes = jf0.readBytes()
        assertFalse(afterBytes.all { it == 0x42.toByte() })
        assertTrue(engine.unlockVault("real-pr") is DualVaultEngine.UnlockOutcome.Failed)
    }

    @Test
    fun `full reset wipes vault and journals and resets failed attempt counter`() {
        val store = InMemoryPolicyStore()
        val engine = DualVaultEngine(
            filesDir = tmp.newFolder("full-reset"),
            policyStore = store,
            argonMemoryKib = 1024,
            argonIterations = 1
        )
        engine.setupVault(
            primaryPassphrase = "real-rst",
            secondaryPassphrase = "fake-rst",
            wipeOnWrongEnabled = true,
            wipeWrongThreshold = 5
        )
        engine.lockVault()
        engine.unlockVault("bad-1")
        engine.unlockVault("bad-2")
        assertEquals(2, store.getInt("failed_unlock_attempts", -1))

        engine.resetAllVaults()
        assertFalse(engine.isInitialized())
        assertFalse(engine.vaultFile.exists())
        assertFalse(engine.journalFile(0).exists())
        assertFalse(engine.journalFile(1).exists())
        assertEquals(0, store.getInt("failed_unlock_attempts", -1))
    }

    @Test
    fun `bundle wipe overwrites wrapped bundle region on shred`() {
        val engine = newEngine("bundle-wipe")
        engine.setupVault(
            primaryPassphrase = "real-bw",
            secondaryPassphrase = "fake-bw"
        )
        val before = ByteArray(DualVaultEngine.BUNDLE_BLOB_SIZE)
        RandomAccessFile(engine.vaultFile, "r").use { raf ->
            raf.seek(DualVaultEngine.WRAP_BASE_OFFSET)
            raf.readFully(before)
        }
        engine.lockVault()
        engine.shredLayer(0)

        val after = ByteArray(DualVaultEngine.BUNDLE_BLOB_SIZE)
        RandomAccessFile(engine.vaultFile, "r").use { raf ->
            raf.seek(DualVaultEngine.WRAP_BASE_OFFSET)
            raf.readFully(after)
        }
        assertFalse("Wrapped bundle region must be overwritten on shred", before.contentEquals(after))
    }

    @Test
    fun `rotation wipe overwrites old layer B journal and updates passwords`() {
        val engine = newEngine("rotation-wipe")
        engine.setupVault(
            primaryPassphrase = "real-rot",
            secondaryPassphrase = "fake-old",
            criticalPassphrase = "crit-old"
        )
        engine.lockVault()

        val oldB = engine.unlockVault("fake-old") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, oldB.slotIndex)
        engine.appendRecord(RecordType.DATA, "old decoy secret".toByteArray())
        engine.lockVault()

        val rotated = engine.updateSecondaryPasswords(
            primaryPassphrase = "real-rot",
            newSecondaryPassphrase = "fake-new",
            newCriticalPassphrase = "crit-new"
        )
        assertTrue(rotated is DualVaultEngine.UnlockOutcome.Unlocked && rotated.slotIndex == 1)

        // Old secondary & critical passwords no longer work
        assertTrue(engine.unlockVault("fake-old") is DualVaultEngine.UnlockOutcome.Failed)
        assertTrue(engine.unlockVault("crit-old") is DualVaultEngine.UnlockOutcome.Failed)

        // New secondary password opens a fresh Layer B with zero old records
        val newB = engine.unlockVault("fake-new") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, newB.slotIndex)
        assertTrue(engine.readAllRecords().isEmpty())
        engine.lockVault()

        // New critical password works and shreds Layer A
        val newC = engine.unlockVault("crit-new") as DualVaultEngine.UnlockOutcome.Unlocked
        assertEquals(1, newC.slotIndex)
        engine.lockVault()
        assertTrue(engine.unlockVault("real-rot") is DualVaultEngine.UnlockOutcome.Failed)
    }

    @Test
    fun `failed attempt counter increments and triggers wipe at threshold`() {
        val store = InMemoryPolicyStore()
        val engine = DualVaultEngine(
            filesDir = tmp.newFolder("counter-test"),
            policyStore = store,
            argonMemoryKib = 1024,
            argonIterations = 1
        )
        engine.setupVault(
            primaryPassphrase = "real-cnt",
            secondaryPassphrase = "fake-cnt",
            wipeOnWrongEnabled = true,
            wipeWrongThreshold = 3
        )
        engine.lockVault()

        assertTrue(engine.unlockVault("x1") is DualVaultEngine.UnlockOutcome.Failed)
        assertEquals(1, store.getInt("failed_unlock_attempts", -1))
        assertTrue(engine.unlockVault("x2") is DualVaultEngine.UnlockOutcome.Failed)
        assertEquals(2, store.getInt("failed_unlock_attempts", -1))
        assertTrue(engine.unlockVault("x3") is DualVaultEngine.UnlockOutcome.Failed)
        assertEquals(0, store.getInt("failed_unlock_attempts", -1))
        assertTrue(engine.unlockVault("real-cnt") is DualVaultEngine.UnlockOutcome.Failed)
    }

    @Test
    fun `encryptMessage refuses unknown recipient instead of falling back to own key`() {
        val alice = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val bob = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))

        var failed = false
        try {
            alice.encryptMessage(bob.getPublicIdentityFingerprint(), "secret".toByteArray(Charsets.UTF_8))
        } catch (_: IllegalStateException) {
            failed = true
        }
        assertTrue("encryptMessage must fail when peer public key is missing", failed)
    }

    @Test
    fun `ensureVerifiedPeerKey returns clear errors on fetch failure and fingerprint mismatch`() {
        val alice = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val bob = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val mallory = SignalProtocolAdapter(CryptoPrimitives.randomBytes(32))
        val ownFp = alice.getPublicIdentityFingerprint()
        val bobFp = bob.getPublicIdentityFingerprint()

        val parseKey: (String) -> String? = { body ->
            Regex(""""identity_key"\s*:\s*"([^"]*)"""").find(body)?.groupValues?.get(1)
        }

        // 1. Fetch exception -> PeerKeyFetchFailed
        val errFetchEx = MessengerBridgeImpl.ensureVerifiedPeerKey(
            adapter = alice,
            targetFp = bobFp,
            ownFp = ownFp,
            fetchPrekey = { throw RuntimeException("network down") },
            parseIdentityKey = parseKey,
            decodeBase64 = { Base64.getDecoder().decode(it) }
        )
        assertEquals("PeerKeyFetchFailed", errFetchEx)
        assertFalse(alice.hasPeerPublicKey(bobFp))

        // 2. Non-2xx response -> PeerKeyFetchFailed
        val errHttp = MessengerBridgeImpl.ensureVerifiedPeerKey(
            adapter = alice,
            targetFp = bobFp,
            ownFp = ownFp,
            fetchPrekey = { DirectTransport.HttpResponse(404, "") },
            parseIdentityKey = parseKey,
            decodeBase64 = { Base64.getDecoder().decode(it) }
        )
        assertEquals("PeerKeyFetchFailed", errHttp)
        assertFalse(alice.hasPeerPublicKey(bobFp))

        // 3. Mismatched SHA-256 -> PeerKeyFingerprintMismatch
        val malloryB64 = Base64.getEncoder().encodeToString(mallory.getPublicKeyBytes())
        val errMismatch = MessengerBridgeImpl.ensureVerifiedPeerKey(
            adapter = alice,
            targetFp = bobFp,
            ownFp = ownFp,
            fetchPrekey = { DirectTransport.HttpResponse(200, """{"identity_key":"$malloryB64"}""") },
            parseIdentityKey = parseKey,
            decodeBase64 = { Base64.getDecoder().decode(it) }
        )
        assertEquals("PeerKeyFingerprintMismatch", errMismatch)
        assertFalse(alice.hasPeerPublicKey(bobFp))

        // 4. Matching key -> succeeds and registers Bob's key
        val bobB64 = Base64.getEncoder().encodeToString(bob.getPublicKeyBytes())
        val errOk = MessengerBridgeImpl.ensureVerifiedPeerKey(
            adapter = alice,
            targetFp = bobFp,
            ownFp = ownFp,
            fetchPrekey = { DirectTransport.HttpResponse(200, """{"identity_key":"$bobB64"}""") },
            parseIdentityKey = parseKey,
            decodeBase64 = { Base64.getDecoder().decode(it) }
        )
        assertNull(errOk)
        assertTrue(alice.hasPeerPublicKey(bobFp))
    }
}
