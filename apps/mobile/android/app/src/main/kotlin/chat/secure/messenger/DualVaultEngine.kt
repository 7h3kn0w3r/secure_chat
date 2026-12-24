package chat.secure.messenger

import chat.secure.storage.journal.AeadJournal
import chat.secure.storage.journal.CryptoPrimitives
import chat.secure.storage.journal.RecordType
import chat.secure.storage.journal.VaultHeader
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.File
import java.io.RandomAccessFile
import javax.crypto.AEADBadTagException

/**
 * DualVaultEngine — Production core for the 3-Password Hidden Vault (ADR-004):
 *
 * - Password 1 (Slot 0): Primary / Real Vault (Layer A -> journal_0.bin + Identity A).
 * - Password 2 (Slot 1): Normal Fake Vault (Layer B -> journal_1.bin + Identity B).
 *                        Opens Layer B normally without erasing Layer A.
 * - Password 3 (Slot 2): Critical / Panic Password (Layer B -> journal_1.bin + Identity B).
 *                        Opens the SAME Layer B cleanly while IMMEDIATELY & PERMANENTLY
 *                        crypto-shredding Layer A (Slot 0 + wrapped bundle + journal_0.bin).
 *
 * All three slots reside inside the fixed 1 MiB CSPRNG-filled vault.bin container;
 * unprovisioned slots are indistinguishable from random padding.
 */
class DualVaultEngine(
    private val filesDir: File,
    private val policyStore: PolicyStore,
    private val argonMemoryKib: Int = VaultHeader.ARGON2_MEMORY_KIB,
    private val argonIterations: Int = VaultHeader.ARGON2_ITERATIONS
) {
    interface PolicyStore {
        fun getBoolean(key: String, default: Boolean): Boolean
        fun putBoolean(key: String, value: Boolean)
        fun getInt(key: String, default: Int): Int
        fun putInt(key: String, value: Int)
    }

    companion object {
        const val CONTAINER_SIZE = 1024L * 1024L // 1 MiB
        const val DUMMY_JOURNAL_SIZE = 128L * 1024L // 128 KiB
        const val WRAP_BASE_OFFSET = 512L
        const val WRAP_STRIDE = 512L
        const val CRITICAL_SLOT_OFFSET = 1536L
        const val KEY_BYTES = 32
        const val SEED_BYTES = 32
        const val BUNDLE_PLAIN_SIZE = KEY_BYTES + SEED_BYTES // 64 bytes
        const val BUNDLE_BLOB_SIZE = 12 + BUNDLE_PLAIN_SIZE + 16 // 92 bytes
        const val CRITICAL_BLOB_SIZE = 16 + BUNDLE_BLOB_SIZE // 108 bytes: salt(16) + nonce(12) + sealed(80)
        private val CRITICAL_AAD = "SCV1-CRITICAL-SLOT2".toByteArray(Charsets.UTF_8)

        private const val KEY_WIPE_ON_WRONG = "wipe_on_wrong_enabled"
        private const val KEY_WIPE_THRESHOLD = "wipe_wrong_threshold"
        private const val KEY_FAILED_ATTEMPTS = "failed_unlock_attempts"
    }

    data class WipePolicy(
        val wipeOnWrongEnabled: Boolean,
        val wipeWrongThreshold: Int
    )

    sealed class UnlockOutcome {
        data class Unlocked(val slotIndex: Int) : UnlockOutcome()
        data class Failed(val message: String) : UnlockOutcome()
    }

    val vaultFile: File get() = File(filesDir, "vault.bin")
    fun journalFile(slot: Int): File = File(filesDir, "journal_${slot}.bin")

    private val lock = Any()
    var activeJournal: AeadJournal? = null
        private set
    var activeLayer: Int = -1
        private set
    var signalAdapter: SignalProtocolAdapter? = null
        private set

    fun isInitialized(): Boolean =
        vaultFile.exists() && vaultFile.length() >= VaultHeader.VAULT_HEADER_SIZE

    fun getWipePolicy(): WipePolicy = WipePolicy(
        wipeOnWrongEnabled = policyStore.getBoolean(KEY_WIPE_ON_WRONG, false),
        wipeWrongThreshold = policyStore.getInt(KEY_WIPE_THRESHOLD, 1).coerceIn(1, 10)
    )

    fun saveWipePolicy(
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Int
    ) {
        policyStore.putBoolean(KEY_WIPE_ON_WRONG, wipeOnWrongEnabled)
        policyStore.putInt(KEY_WIPE_THRESHOLD, wipeWrongThreshold.coerceIn(1, 10))
        policyStore.putInt(KEY_FAILED_ATTEMPTS, 0)
    }

    /**
     * Initialize 1 MiB vault container with up to 3 distinct passwords:
     * - [primaryPassphrase]  (Layer A — Real)
     * - [secondaryPassphrase] (Layer B — Normal Fake, does not wipe Layer A)
     * - [criticalPassphrase]  (Layer B — Critical Panic, opens Layer B AND permanently shreds Layer A)
     */
    fun setupVault(
        primaryPassphrase: String,
        secondaryPassphrase: String,
        criticalPassphrase: String = "",
        wipeOnWrongEnabled: Boolean = false,
        wipeWrongThreshold: Int = 1,
        initialDecoyMessages: List<String> = emptyList()
    ): UnlockOutcome {
        if (primaryPassphrase.isEmpty()) {
            return UnlockOutcome.Failed("Primary password cannot be empty")
        }
        if (secondaryPassphrase.isNotEmpty() && secondaryPassphrase == primaryPassphrase) {
            return UnlockOutcome.Failed("Layer B password must differ from Primary password")
        }
        if (criticalPassphrase.isNotEmpty()) {
            if (secondaryPassphrase.isEmpty()) {
                return UnlockOutcome.Failed("Enable Layer B password to use a Critical Wipe password")
            }
            if (criticalPassphrase == primaryPassphrase || criticalPassphrase == secondaryPassphrase) {
                return UnlockOutcome.Failed("Critical password must be different from both Password A and Password B")
            }
        }

        synchronized(lock) {
            closeActiveLocked()
            if (!filesDir.exists()) filesDir.mkdirs()

            // 1. Create 1 MiB CSPRNG-filled container (all slots start indistinguishable)
            VaultHeader.createContainer(vaultFile, CONTAINER_SIZE)

            // 2. Pre-fill BOTH journal files with CSPRNG entropy
            for (slot in 0 until VaultHeader.SLOT_COUNT) {
                fillWithCsprng(journalFile(slot), DUMMY_JOURNAL_SIZE)
            }

            // 3. Provision Slot 0 (Primary / Layer A) + keep open
            val primaryChars = primaryPassphrase.toCharArray()
            val b0 = try {
                provisionSlotWithJournalLocked(0, primaryChars, keepOpen = true)
            } finally {
                CryptoPrimitives.zeroize(primaryChars)
            }
            CryptoPrimitives.zeroize(b0)

            // 4. Provision Slot 1 (Normal Fake / Layer B) and optional Slot 2 (Critical Panic -> Layer B)
            if (secondaryPassphrase.isNotEmpty()) {
                val secondaryChars = secondaryPassphrase.toCharArray()
                val b1 = try {
                    provisionSlotWithJournalLocked(
                        1,
                        secondaryChars,
                        keepOpen = false,
                        seedMessages = initialDecoyMessages
                    )
                } finally {
                    CryptoPrimitives.zeroize(secondaryChars)
                }
                try {
                    if (criticalPassphrase.isNotEmpty()) {
                        val criticalChars = criticalPassphrase.toCharArray()
                        try {
                            writeCriticalSlotLocked(criticalChars, b1)
                        } finally {
                            CryptoPrimitives.zeroize(criticalChars)
                        }
                    }
                } finally {
                    CryptoPrimitives.zeroize(b1)
                }
            }

            saveWipePolicy(wipeOnWrongEnabled, wipeWrongThreshold)
        }
        return UnlockOutcome.Unlocked(0)
    }

    /**
     * Attempt unlock against:
     * 1. Slot 0 (Primary A) -> opens Layer A.
     * 2. Slot 1 (Normal Fake B) -> opens Layer B without wiping Layer A.
     * 3. Slot 2 (Critical Panic) -> permanently shreds Layer A (Slot 0 + journal_0.bin) and opens Layer B.
     * 4. None matched -> indistinguishable failure.
     */
    fun unlockVault(passphrase: String): UnlockOutcome {
        if (!vaultFile.exists()) {
            return UnlockOutcome.Failed("Invalid passphrase")
        }

        val passphraseChars = passphrase.toCharArray()
        val unlockResult = try {
            VaultHeader.tryUnlock(
                vaultFile,
                passphraseChars,
                argonMemoryKib,
                argonIterations
            )
        } finally {
            CryptoPrimitives.zeroize(passphraseChars)
        }

        when (unlockResult) {
            is VaultHeader.UnlockResult.Dataset -> {
                val slot = unlockResult.slotIndex
                val slotMk = unlockResult.masterKey
                var bundle: ByteArray? = null
                try {
                    bundle = readAndUnwrapBundle(slot, slotMk)
                    openJournalFromBundle(slot, bundle)
                    // Any valid credential starts a new consecutive-failure window.
                    policyStore.putInt(KEY_FAILED_ATTEMPTS, 0)
                    return UnlockOutcome.Unlocked(slot)
                } catch (_: Exception) {
                    return UnlockOutcome.Failed("Invalid passphrase")
                } finally {
                    CryptoPrimitives.zeroize(slotMk)
                    CryptoPrimitives.zeroize(bundle)
                }
            }

            VaultHeader.UnlockResult.NoMatch -> {
                // Check Critical Panic Slot 2 (opens Layer B AND permanently shreds Layer A!)
                val criticalChars = passphrase.toCharArray()
                val criticalBundle = try {
                    tryUnlockCriticalSlot(criticalChars)
                } finally {
                    CryptoPrimitives.zeroize(criticalChars)
                }
                if (criticalBundle != null) {
                    var layerAWiped = false
                    try {
                        synchronized(lock) {
                            closeActiveLocked()
                            // Complete all Layer A overwrite targets before reporting a wipe.
                            shredSlotOnlyLocked(0)
                            layerAWiped = true
                            // Open Layer B only after Layer A wipe has completed.
                            openJournalFromBundleLocked(1, criticalBundle)
                            policyStore.putInt(KEY_FAILED_ATTEMPTS, 0)
                        }
                        return UnlockOutcome.Unlocked(1)
                    } catch (_: Exception) {
                        return UnlockOutcome.Failed(
                            if (layerAWiped) {
                                "Layer A wipe completed, but Layer B could not be opened. Try Password B or C again."
                            } else {
                                "Critical wipe was incomplete. Do not assume Layer A has been erased."
                            }
                        )
                    } finally {
                        CryptoPrimitives.zeroize(criticalBundle)
                    }
                }

                // Wrong password (not A, not B, not Critical C)
                handleWrongPasswordAttempt()
                return UnlockOutcome.Failed("Invalid passphrase")
            }
        }
    }

    /**
     * Authorize with Primary Password A to set/rotate Layer B Normal Password
     * and/or Critical Panic Password. Keeps Layer B's existing journal if rotating
     * passwords or provisions fresh if Layer B wasn't provisioned yet.
     */
    fun updateSecondaryPasswords(
        primaryPassphrase: String,
        newSecondaryPassphrase: String,
        newCriticalPassphrase: String
    ): UnlockOutcome {
        if (!vaultFile.exists()) return UnlockOutcome.Failed("Vault not initialized")
        if (newSecondaryPassphrase.isEmpty()) {
            return UnlockOutcome.Failed("Layer B password cannot be empty")
        }
        if (newSecondaryPassphrase == primaryPassphrase) {
            return UnlockOutcome.Failed("Layer B password must differ from Primary password")
        }
        if (newCriticalPassphrase.isNotEmpty() &&
            (newCriticalPassphrase == primaryPassphrase || newCriticalPassphrase == newSecondaryPassphrase)
        ) {
            return UnlockOutcome.Failed("Critical password must differ from both Password A and Password B")
        }

        val primaryChars = primaryPassphrase.toCharArray()
        val verify = try {
            VaultHeader.tryUnlock(
                vaultFile,
                primaryChars,
                argonMemoryKib,
                argonIterations
            )
        } finally {
            CryptoPrimitives.zeroize(primaryChars)
        }
        val verifiedPrimary = (verify as? VaultHeader.UnlockResult.Dataset)?.also {
            CryptoPrimitives.zeroize(it.masterKey)
        }?.slotIndex == 0

        if (!verifiedPrimary) {
            return UnlockOutcome.Failed("Primary password verification failed")
        }

        synchronized(lock) {
            if (activeLayer == 1) closeActiveLocked()
            val secondaryChars = newSecondaryPassphrase.toCharArray()
            val b1 = try {
                provisionSlotWithJournalLocked(1, secondaryChars, keepOpen = false)
            } finally {
                CryptoPrimitives.zeroize(secondaryChars)
            }
            try {
                if (newCriticalPassphrase.isNotEmpty()) {
                    val criticalChars = newCriticalPassphrase.toCharArray()
                    try {
                        writeCriticalSlotLocked(criticalChars, b1)
                    } finally {
                        CryptoPrimitives.zeroize(criticalChars)
                    }
                } else {
                    overwriteRandomVaultRegion(CRITICAL_SLOT_OFFSET, CRITICAL_BLOB_SIZE)
                }
            } finally {
                CryptoPrimitives.zeroize(b1)
            }
        }
        return UnlockOutcome.Unlocked(1)
    }

    fun updateWipePolicyAuthorized(
        primaryPassphrase: String,
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Int
    ): Boolean {
        if (!vaultFile.exists()) return false
        val primaryChars = primaryPassphrase.toCharArray()
        val verify = try {
            VaultHeader.tryUnlock(
                vaultFile,
                primaryChars,
                argonMemoryKib,
                argonIterations
            )
        } finally {
            CryptoPrimitives.zeroize(primaryChars)
        }
        val verifiedPrimary = (verify as? VaultHeader.UnlockResult.Dataset)?.also {
            CryptoPrimitives.zeroize(it.masterKey)
        }?.slotIndex == 0
        if (!verifiedPrimary) return false

        saveWipePolicy(wipeOnWrongEnabled, wipeWrongThreshold)
        return true
    }

    fun lockVault() {
        synchronized(lock) { closeActiveLocked() }
    }

    fun shredLayer(layer: Int) {
        if (layer !in 0 until VaultHeader.SLOT_COUNT) return
        synchronized(lock) {
            shredSlotOnlyLocked(layer)
            if (layer == 1) {
                overwriteRandomVaultRegion(CRITICAL_SLOT_OFFSET, CRITICAL_BLOB_SIZE)
            }
        }
    }

    fun resetAllVaults() {
        synchronized(lock) {
            closeActiveLocked()
            var failure: Exception? = null
            fun attempt(action: () -> Unit) {
                try {
                    action()
                } catch (e: Exception) {
                    if (failure == null) failure = e else failure?.addSuppressed(e)
                }
            }

            for (slot in 0 until VaultHeader.SLOT_COUNT) {
                val jf = journalFile(slot)
                if (jf.exists()) {
                    attempt {
                        // Do not unlink any old journal until its full current
                        // extent has been overwritten and synced.
                        fillWithCsprng(jf, maxOf(jf.length(), DUMMY_JOURNAL_SIZE))
                        if (!jf.delete()) {
                            RandomAccessFile(jf, "rw").use { raf ->
                                raf.setLength(0)
                                raf.fd.sync()
                            }
                        }
                    }
                }
            }
            if (vaultFile.exists()) {
                attempt {
                    // Wrapped bundles and the critical-password slot live beyond the
                    // 256-byte header. Overwrite the entire container before unlinking it.
                    fillWithCsprng(vaultFile, maxOf(vaultFile.length(), CONTAINER_SIZE))
                    if (!vaultFile.delete()) {
                        RandomAccessFile(vaultFile, "rw").use { raf ->
                            raf.setLength(0)
                            raf.fd.sync()
                        }
                    }
                }
            }
            policyStore.putInt(KEY_FAILED_ATTEMPTS, 0)
            failure?.let { throw IllegalStateException("One or more vault reset wipes failed", it) }
        }
    }

    fun appendRecord(type: RecordType, payload: ByteArray): Long {
        synchronized(lock) {
            val j = activeJournal ?: throw IllegalStateException("Vault is locked")
            return j.append(type, payload)
        }
    }

    fun readAllRecords(): List<ByteArray> {
        synchronized(lock) {
            val j = activeJournal ?: return emptyList()
            return j.readAll().map { it.payload }
        }
    }

    fun activeIdentityFingerprint(): String? = synchronized(lock) {
        signalAdapter?.getPublicIdentityFingerprint()
    }

    fun activeAdapter(): SignalProtocolAdapter? = synchronized(lock) { signalAdapter }

    // ── Internal helpers ─────────────────────────────────────────────────────

    private fun openJournalFromBundle(slot: Int, bundle: ByteArray) {
        synchronized(lock) {
            closeActiveLocked()
            openJournalFromBundleLocked(slot, bundle)
        }
    }

    private fun openJournalFromBundleLocked(slot: Int, bundle: ByteArray) {
        val jmk = bundle.copyOfRange(0, KEY_BYTES)
        val seed = bundle.copyOfRange(KEY_BYTES, BUNDLE_PLAIN_SIZE)
        var openedJournal: AeadJournal? = null
        try {
            openedJournal = AeadJournal.openExisting(journalFile(slot), jmk)
            val adapter = SignalProtocolAdapter(seed)
            activeJournal = openedJournal
            activeLayer = slot
            signalAdapter = adapter
        } catch (t: Throwable) {
            openedJournal?.let { runCatching { it.close() } }
            throw t
        } finally {
            CryptoPrimitives.zeroize(jmk)
            CryptoPrimitives.zeroize(seed)
        }
    }

    private fun writeCriticalSlotLocked(criticalPassphrase: CharArray, layerBBundle: ByteArray) {
        require(layerBBundle.size == BUNDLE_PLAIN_SIZE)
        val salt = CryptoPrimitives.randomBytes(16)
        val nonce = CryptoPrimitives.randomBytes(12)
        val kek = argon2id(criticalPassphrase, salt)
        try {
            val sealed = CryptoPrimitives.aesGcmSeal(kek, nonce, layerBBundle, CRITICAL_AAD)
            val blob = ByteArray(CRITICAL_BLOB_SIZE)
            salt.copyInto(blob, 0)
            nonce.copyInto(blob, 16)
            sealed.copyInto(blob, 28)
            RandomAccessFile(vaultFile, "rw").use { raf ->
                raf.seek(CRITICAL_SLOT_OFFSET)
                raf.write(blob)
                raf.fd.sync()
            }
        } finally {
            CryptoPrimitives.zeroize(kek)
        }
    }

    private fun tryUnlockCriticalSlot(passphrase: CharArray): ByteArray? {
        if (vaultFile.length() < CRITICAL_SLOT_OFFSET + CRITICAL_BLOB_SIZE) return null
        val blob = ByteArray(CRITICAL_BLOB_SIZE)
        RandomAccessFile(vaultFile, "r").use { raf ->
            raf.seek(CRITICAL_SLOT_OFFSET)
            raf.readFully(blob)
        }
        val salt = blob.copyOfRange(0, 16)
        val nonce = blob.copyOfRange(16, 28)
        val sealed = blob.copyOfRange(28, CRITICAL_BLOB_SIZE)
        val kek = argon2id(passphrase, salt)
        return try {
            CryptoPrimitives.aesGcmOpen(kek, nonce, sealed, CRITICAL_AAD)
        } catch (_: AEADBadTagException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            CryptoPrimitives.zeroize(kek)
        }
    }

    private fun argon2id(passphrase: CharArray, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(argonIterations)
            .withMemoryAsKB(argonMemoryKib)
            .withParallelism(VaultHeader.ARGON2_PARALLELISM)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val out = ByteArray(32)
        generator.generateBytes(passphrase, out)
        return out
    }

    private fun handleWrongPasswordAttempt() {
        val policy = getWipePolicy()
        if (!policy.wipeOnWrongEnabled) return

        synchronized(lock) {
            val attempts = policyStore.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
            if (attempts >= policy.wipeWrongThreshold) {
                shredSlotOnlyLocked(0)
                policyStore.putInt(KEY_FAILED_ATTEMPTS, 0)
            } else {
                policyStore.putInt(KEY_FAILED_ATTEMPTS, attempts)
            }
        }
    }

    private fun shredSlotOnlyLocked(slot: Int) {
        if (slot == activeLayer) {
            activeJournal?.let { j -> runCatching { j.cryptoShred() } }
            activeJournal = null
            activeLayer = -1
            signalAdapter?.let { adapter -> runCatching { adapter.destroy() } }
            signalAdapter = null
        }

        // Attempt every independent storage target even when one write fails.
        // Report incomplete wipe only after all remaining targets were attempted.
        var failure: Throwable? = null
        fun attempt(action: () -> Unit) {
            try {
                action()
            } catch (t: Throwable) {
                if (failure == null) failure = t else failure?.addSuppressed(t)
            }
        }

        if (vaultFile.exists()) {
            attempt { VaultHeader.shredSlot(vaultFile, slot) }
            attempt {
                overwriteRandomVaultRegion(
                    WRAP_BASE_OFFSET + slot * WRAP_STRIDE,
                    BUNDLE_BLOB_SIZE
                )
            }
        }
        val jf = journalFile(slot)
        val wipeLen = maxOf(if (jf.exists()) jf.length() else 0L, DUMMY_JOURNAL_SIZE)
        attempt { fillWithCsprng(jf, wipeLen) }

        failure?.let { throw IllegalStateException("Layer $slot crypto-shred was incomplete", it) }
    }

    /** Returns raw 64-byte bundle [journalMk || identitySeed]; caller MUST zeroize! */
    private fun provisionSlotWithJournalLocked(
        slot: Int,
        passphrase: CharArray,
        keepOpen: Boolean,
        seedMessages: List<String> = emptyList()
    ): ByteArray {
        val jf = journalFile(slot)
        if (jf.exists()) {
            // Password rotation/re-provisioning must not merely unlink the old
            // journal: overwrite its complete extent before creating a fresh one.
            fillWithCsprng(jf, maxOf(jf.length(), DUMMY_JOURNAL_SIZE))
            if (!jf.delete()) {
                RandomAccessFile(jf, "rw").use { raf ->
                    raf.setLength(0)
                    raf.fd.sync()
                }
            }
        }

        val bundle = ByteArray(BUNDLE_PLAIN_SIZE)
        val slotMk = VaultHeader.provisionSlot(
            vaultFile,
            slot,
            passphrase,
            argonMemoryKib,
            argonIterations
        )
        var created: AeadJournal.CreateResult? = null
        var seed: ByteArray? = null
        try {
            val createdResult = AeadJournal.createNew(jf)
            created = createdResult
            val seedBytes = CryptoPrimitives.randomBytes(SEED_BYTES)
            seed = seedBytes
            createdResult.masterKey.copyInto(bundle, 0)
            seedBytes.copyInto(bundle, KEY_BYTES)
            sealAndWriteBundle(slot, slotMk, createdResult.masterKey, seedBytes)
            if (seedMessages.isNotEmpty()) {
                val baseTs = System.currentTimeMillis() - (seedMessages.size * 60_000L)
                seedMessages.forEachIndexed { idx, line ->
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        val recJson = buildCoverRecordJson(
                            id = "seed-$slot-$idx",
                            text = trimmed,
                            ts = baseTs + idx * 60_000L,
                            out = idx % 2 == 1
                        )
                        val recordBytes = recJson.toByteArray(Charsets.UTF_8)
                        try {
                            createdResult.journal.append(RecordType.DATA, recordBytes)
                        } finally {
                            CryptoPrimitives.zeroize(recordBytes)
                        }
                    }
                }
            }
            if (keepOpen) {
                val adapter = SignalProtocolAdapter(seedBytes)
                activeJournal = createdResult.journal
                activeLayer = slot
                signalAdapter = adapter
            } else {
                createdResult.journal.close()
            }
            return bundle
        } catch (t: Throwable) {
            CryptoPrimitives.zeroize(bundle)
            created?.journal?.let { journal ->
                runCatching { journal.cryptoShred() }
                runCatching { fillWithCsprng(jf, maxOf(jf.length(), DUMMY_JOURNAL_SIZE)) }
            }
            throw t
        } finally {
            CryptoPrimitives.zeroize(slotMk)
            CryptoPrimitives.zeroize(created?.masterKey)
            CryptoPrimitives.zeroize(seed)
        }
    }

    private fun sealAndWriteBundle(
        slot: Int,
        slotMk: ByteArray,
        journalMk: ByteArray,
        identitySeed: ByteArray
    ) {
        val plain = ByteArray(BUNDLE_PLAIN_SIZE)
        journalMk.copyInto(plain, 0)
        identitySeed.copyInto(plain, KEY_BYTES)
        val nonce = CryptoPrimitives.randomBytes(12)
        val aad = "slot${slot}-bundle/v1".toByteArray(Charsets.UTF_8)
        val sealed = try {
            CryptoPrimitives.aesGcmSeal(slotMk, nonce, plain, aad)
        } finally {
            CryptoPrimitives.zeroize(plain)
            CryptoPrimitives.zeroize(aad)
        }

        val blob = ByteArray(BUNDLE_BLOB_SIZE)
        nonce.copyInto(blob, 0)
        sealed.copyInto(blob, 12)
        try {
            RandomAccessFile(vaultFile, "rw").use { raf ->
                raf.seek(WRAP_BASE_OFFSET + slot * WRAP_STRIDE)
                raf.write(blob)
                raf.fd.sync()
            }
        } finally {
            CryptoPrimitives.zeroize(sealed)
            CryptoPrimitives.zeroize(blob)
        }
    }

    private fun readAndUnwrapBundle(slot: Int, slotMk: ByteArray): ByteArray {
        val blob = ByteArray(BUNDLE_BLOB_SIZE)
        RandomAccessFile(vaultFile, "r").use { raf ->
            raf.seek(WRAP_BASE_OFFSET + slot * WRAP_STRIDE)
            raf.readFully(blob)
        }
        val nonce = blob.copyOfRange(0, 12)
        val sealed = blob.copyOfRange(12, BUNDLE_BLOB_SIZE)
        val aad = "slot${slot}-bundle/v1".toByteArray(Charsets.UTF_8)
        return CryptoPrimitives.aesGcmOpen(slotMk, nonce, sealed, aad)
    }

    private fun fillWithCsprng(file: File, sizeBytes: Long) {
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength(sizeBytes)
            raf.seek(0)
            var written = 0L
            val chunk = ByteArray(32 * 1024)
            try {
                while (written < sizeBytes) {
                    CryptoPrimitives.fillRandomBytes(chunk)
                    val toWrite = minOf(chunk.size.toLong(), sizeBytes - written).toInt()
                    raf.write(chunk, 0, toWrite)
                    written += toWrite
                }
                raf.fd.sync()
            } finally {
                CryptoPrimitives.zeroize(chunk)
            }
        }
    }

    private fun overwriteRandomVaultRegion(offset: Long, len: Int) {
        if (!vaultFile.exists()) return
        RandomAccessFile(vaultFile, "rw").use { raf ->
            raf.seek(offset)
            raf.write(CryptoPrimitives.randomBytes(len))
            raf.fd.sync()
        }
    }

    private fun buildCoverRecordJson(id: String, text: String, ts: Long, out: Boolean): String {
        val escText = buildString(text.length + 8) {
            for (c in text) {
                when (c) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(c)
                }
            }
        }
        return """{"id":"$id","peer":"contact-cover","sender":"Friend","text":"$escText","ts":$ts,"out":$out}"""
    }

    private fun closeActiveLocked() {
        activeJournal?.let { runCatching { it.close() } }
        activeJournal = null
        activeLayer = -1
        signalAdapter?.let { adapter -> runCatching { adapter.destroy() } }
        signalAdapter = null
    }
}
