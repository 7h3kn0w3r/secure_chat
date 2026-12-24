package chat.secure.messenger

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import chat.secure.storage.journal.CryptoPrimitives
import chat.secure.storage.journal.RecordType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * MessengerBridgeImpl — Implementation of the Pigeon bridge (ADR-001).
 *
 * Delegates all Dual-Slot vault management, Argon2id unlocking, per-layer AEAD
 * journals, and Wrong-Password Auto-Wipe of Primary Layer A (preserving Decoy
 * Layer B) to [DualVaultEngine], keeping security logic strictly in Kotlin.
 */
class MessengerBridgeImpl(private val context: Context) : MessengerNativeApi {

    companion object {
        private const val PREFS_NAME = "secure_chat_prefs"
        private const val PREF_SERVER_URL = "server_url"

        /**
         * Ensures a verified peer public key is registered on [adapter] before encrypting
         * to a non-self recipient. Returns null on success, or a clear errorClass on failure.
         */
        internal fun ensureVerifiedPeerKey(
            adapter: SignalProtocolAdapter,
            targetFp: String,
            ownFp: String,
            fetchPrekey: (String) -> DirectTransport.HttpResponse,
            parseIdentityKey: (String) -> String?,
            decodeBase64: (String) -> ByteArray
        ): String? {
            if (targetFp == ownFp || adapter.hasPeerPublicKey(targetFp)) return null

            val pkResp = try {
                fetchPrekey(targetFp)
            } catch (_: Exception) {
                return "PeerKeyFetchFailed"
            }
            if (pkResp.statusCode !in 200..299 || pkResp.body.isBlank()) {
                return "PeerKeyFetchFailed"
            }

            val b64 = try {
                parseIdentityKey(pkResp.body)
            } catch (_: Exception) {
                return "PeerKeyInvalid"
            }
            if (b64.isNullOrBlank()) return "PeerKeyNotFound"

            val pkBytes = try {
                decodeBase64(b64)
            } catch (_: Exception) {
                return "PeerKeyInvalid"
            }
            if (pkBytes.size != 32) return "PeerKeyInvalid"

            return try {
                adapter.registerPeerPublicKey(targetFp, pkBytes)
                null
            } catch (_: IllegalArgumentException) {
                "PeerKeyFingerprintMismatch"
            } finally {
                CryptoPrimitives.zeroize(pkBytes)
            }
        }
    }

    private val prefs: SharedPreferences by lazy {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    private val policyStore = object : DualVaultEngine.PolicyStore {
        override fun getBoolean(key: String, default: Boolean): Boolean =
            prefs.getBoolean(key, default)

        override fun putBoolean(key: String, value: Boolean) {
            prefs.edit().putBoolean(key, value).apply()
        }

        override fun getInt(key: String, default: Int): Int =
            prefs.getInt(key, default)

        override fun putInt(key: String, value: Int) {
            prefs.edit().putInt(key, value).apply()
        }
    }

    private val engine = DualVaultEngine(context.filesDir, policyStore)
    private var activeDisplayName: String = ""
    private val seenIncomingIds = mutableSetOf<String>()

    private val transport = DirectTransport(
        prefs.getString(PREF_SERVER_URL, DirectTransport.DEFAULT_SERVER_URL)
            ?: DirectTransport.DEFAULT_SERVER_URL
    )
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // ── Vault status, setup, unlock & auto-wipe ─────────────────────────────

    override fun getVaultStatus(callback: (Result<VaultStatus>) -> Unit) {
        callback(Result.success(VaultStatus(
            isInitialized = engine.isInitialized(),
            serverUrl = transport.serverUrl
        )))
    }

    override fun setupVault(
        primaryPassphrase: String,
        secondaryPassphrase: String,
        criticalPassphrase: String,
        serverUrl: String,
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Long,
        initialDecoyText: String,
        callback: (Result<UnlockResponse>) -> Unit
    ) {
        scope.launch {
            try {
                if (serverUrl.isNotBlank()) {
                    runCatching {
                        transport.updateServerUrl(serverUrl)
                        prefs.edit().putString(PREF_SERVER_URL, transport.serverUrl).apply()
                    }
                }
                seenIncomingIds.clear()
                activeDisplayName = ""

                val decoyLines = initialDecoyText
                    .lines()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }

                when (val outcome = engine.setupVault(
                    primaryPassphrase = primaryPassphrase,
                    secondaryPassphrase = secondaryPassphrase,
                    criticalPassphrase = criticalPassphrase,
                    wipeOnWrongEnabled = wipeOnWrongEnabled,
                    wipeWrongThreshold = wipeWrongThreshold.toInt(),
                    initialDecoyMessages = decoyLines
                )) {
                    is DualVaultEngine.UnlockOutcome.Unlocked -> {
                        publishOwnPrekeyAsync()
                        callback(Result.success(UnlockResponse(
                            success = true,
                            datasetLayer = outcome.slotIndex.toLong(),
                            errorMessage = null
                        )))
                    }
                    is DualVaultEngine.UnlockOutcome.Failed -> {
                        callback(Result.success(UnlockResponse(
                            success = false,
                            datasetLayer = -1L,
                            errorMessage = outcome.message
                        )))
                    }
                }
            } catch (e: Exception) {
                callback(Result.success(UnlockResponse(
                    success = false,
                    datasetLayer = -1L,
                    errorMessage = "Setup failed: ${e.message}"
                )))
            }
        }
    }

    override fun unlockVault(passphrase: String, callback: (Result<UnlockResponse>) -> Unit) {
        scope.launch {
            try {
                seenIncomingIds.clear()
                activeDisplayName = ""
                when (val outcome = engine.unlockVault(passphrase)) {
                    is DualVaultEngine.UnlockOutcome.Unlocked -> {
                        reloadSeenIncomingIds()
                        publishOwnPrekeyAsync()
                        callback(Result.success(UnlockResponse(
                            success = true,
                            datasetLayer = outcome.slotIndex.toLong(),
                            errorMessage = null
                        )))
                    }
                    is DualVaultEngine.UnlockOutcome.Failed -> {
                        callback(Result.success(UnlockResponse(
                            success = false,
                            datasetLayer = -1L,
                            errorMessage = outcome.message
                        )))
                    }
                }
            } catch (e: Exception) {
                callback(Result.failure(e))
            }
        }
    }

    override fun provisionSecondaryPasswords(
        primaryPassphrase: String,
        secondaryPassphrase: String,
        criticalPassphrase: String,
        callback: (Result<UnlockResponse>) -> Unit
    ) {
        scope.launch {
            try {
                when (val outcome = engine.updateSecondaryPasswords(
                    primaryPassphrase,
                    secondaryPassphrase,
                    criticalPassphrase
                )) {
                    is DualVaultEngine.UnlockOutcome.Unlocked -> callback(Result.success(
                        UnlockResponse(success = true, datasetLayer = outcome.slotIndex.toLong(), errorMessage = null)
                    ))
                    is DualVaultEngine.UnlockOutcome.Failed -> callback(Result.success(
                        UnlockResponse(success = false, datasetLayer = -1L, errorMessage = outcome.message)
                    ))
                }
            } catch (e: Exception) {
                callback(Result.success(UnlockResponse(
                    success = false,
                    datasetLayer = -1L,
                    errorMessage = e.message ?: "Failed to configure secondary passwords"
                )))
            }
        }
    }

    override fun getWipePolicy(callback: (Result<WipePolicySummary>) -> Unit) {
        val p = engine.getWipePolicy()
        callback(Result.success(WipePolicySummary(
            wipeOnWrongEnabled = p.wipeOnWrongEnabled,
            wipeWrongThreshold = p.wipeWrongThreshold.toLong()
        )))
    }

    override fun updateWipePolicy(
        primaryPassphrase: String,
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Long,
        callback: (Result<Boolean>) -> Unit
    ) {
        scope.launch {
            val ok = engine.updateWipePolicyAuthorized(
                primaryPassphrase,
                wipeOnWrongEnabled,
                wipeWrongThreshold.toInt()
            )
            callback(Result.success(ok))
        }
    }

    override fun lockVault() {
        engine.lockVault()
        activeDisplayName = ""
        seenIncomingIds.clear()
    }

    override fun shredLayer(layer: Long) {
        if (layer.toInt() == engine.activeLayer) {
            activeDisplayName = ""
            seenIncomingIds.clear()
        }
        engine.shredLayer(layer.toInt())
    }

    override fun resetAllVaults() {
        activeDisplayName = ""
        seenIncomingIds.clear()
        engine.resetAllVaults()
    }

    // ── Direct network status ────────────────────────────────────────────────

    override fun setServerUrl(serverUrl: String, callback: (Result<NetworkStatus>) -> Unit) {
        scope.launch {
            try {
                transport.updateServerUrl(serverUrl)
                prefs.edit().putString(PREF_SERVER_URL, transport.serverUrl).apply()
                publishOwnPrekeyAsync()
                val ok = transport.checkHealth()
                callback(Result.success(NetworkStatus(
                    isConnected = ok,
                    statusText = if (ok) "Direct Relay Connected" else "Relay Offline (Local Vault Ready)",
                    serverUrl = transport.serverUrl
                )))
            } catch (e: Exception) {
                callback(Result.success(NetworkStatus(
                    isConnected = false,
                    statusText = "Invalid URL: ${e.message}",
                    serverUrl = transport.serverUrl
                )))
            }
        }
    }

    override fun getNetworkStatus(callback: (Result<NetworkStatus>) -> Unit) {
        scope.launch {
            val ok = transport.checkHealth()
            callback(Result.success(NetworkStatus(
                isConnected = ok,
                statusText = if (ok) "Direct Relay Connected" else "Relay Offline (Local Vault Ready)",
                serverUrl = transport.serverUrl
            )))
        }
    }

    // ── Identity & LAN peer directory ────────────────────────────────────────

    override fun getOwnSafetyNumber(callback: (Result<String>) -> Unit) {
        callback(Result.success(engine.activeIdentityFingerprint() ?: "vault-locked"))
    }

    override fun setDisplayName(displayName: String, callback: (Result<Unit>) -> Unit) {
        activeDisplayName = displayName.trim().take(32)
        publishOwnPrekeyAsync()
        callback(Result.success(Unit))
    }

    override fun getOnlinePeers(callback: (Result<List<PeerSummary>>) -> Unit) {
        scope.launch {
            try {
                val resp = transport.request("/api/v1/peers", "GET", body = null, timeoutMs = 4000)
                if (resp.statusCode !in 200..299 || resp.body.isBlank()) {
                    return@launch callback(Result.success(emptyList()))
                }
                val arr = runCatching { JSONArray(resp.body.trim()) }.getOrNull()
                    ?: return@launch callback(Result.success(emptyList()))
                val list = mutableListOf<PeerSummary>()
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val id = obj.optString("identity", "")
                    if (id.isBlank()) continue
                    val name = obj.optString("name", "").ifBlank { "User-${id.take(6)}" }
                    val ts = obj.optLong("last_seen", 0L)
                    list.add(PeerSummary(identity = id, name = name, lastSeenMs = ts))
                }
                callback(Result.success(list))
            } catch (_: Exception) {
                callback(Result.success(emptyList()))
            }
        }
    }

    // ── Messaging (Direct Transport + Layer-Scoped AEAD Journal) ─────────────

    override fun sendMessage(
        recipientFingerprint: String,
        messageText: String,
        callback: (Result<SendResult>) -> Unit
    ) {
        scope.launch {
            try {
                val adapter = engine.activeAdapter()
                    ?: return@launch callback(Result.success(
                        SendResult(success = false, relayed = false, errorClass = "VaultLocked")
                    ))

                val ownFp = adapter.getPublicIdentityFingerprint()
                val targetFp = if (recipientFingerprint.isBlank() || recipientFingerprint == "self") {
                    ownFp
                } else {
                    recipientFingerprint.trim()
                }

                val peerKeyErr = ensureVerifiedPeerKey(
                    adapter = adapter,
                    targetFp = targetFp,
                    ownFp = ownFp,
                    fetchPrekey = { fp ->
                        transport.request("/api/v1/prekeys?identity=$fp", "GET")
                    },
                    parseIdentityKey = { body ->
                        JSONObject(body).optString("identity_key", "")
                    },
                    decodeBase64 = { b64 ->
                        Base64.decode(b64, Base64.NO_WRAP)
                    }
                )
                if (peerKeyErr != null || !adapter.hasPeerPublicKey(targetFp)) {
                    return@launch callback(Result.success(
                        SendResult(
                            success = false,
                            relayed = false,
                            errorClass = peerKeyErr ?: "PeerKeyUnavailable"
                        )
                    ))
                }

                val nowMs = System.currentTimeMillis()
                val msgId = "msg-$nowMs-${UUID.randomUUID().toString().take(8)}"
                val plaintextBytes = messageText.toByteArray(Charsets.UTF_8)
                val envelope = try {
                    adapter.encryptMessage(targetFp, plaintextBytes)
                } finally {
                    CryptoPrimitives.zeroize(plaintextBytes)
                }

                val journalRecordJson = JSONObject().apply {
                    put("id", msgId)
                    put("peer", targetFp)
                    put("sender", ownFp)
                    put("text", messageText)
                    put("ts", nowMs)
                    put("out", true)
                }.toString().toByteArray(Charsets.UTF_8)

                try {
                    engine.appendRecord(RecordType.DATA, journalRecordJson)
                } finally {
                    CryptoPrimitives.zeroize(journalRecordJson)
                }

                val packedCiphertext = envelope.ephemeralPubKey + envelope.ciphertext
                val payload = JSONObject().apply {
                    put("id", msgId)
                    put("sender_identity", envelope.senderFingerprint)
                    put("recipient_identity", envelope.recipientFingerprint)
                    put("sequence", envelope.sequence)
                    put("nonce", Base64.encodeToString(envelope.nonce, Base64.NO_WRAP))
                    put("ciphertext", Base64.encodeToString(packedCiphertext, Base64.NO_WRAP))
                    put("created_at", nowMs)
                }.toString().toByteArray(Charsets.UTF_8)

                var relayed = false
                var errClass: String? = null
                try {
                    val resp = transport.request("/api/v1/messages", "POST", payload)
                    if (resp.statusCode in 200..299) {
                        relayed = true
                    } else {
                        errClass = "HTTP_${resp.statusCode}"
                    }
                } catch (e: Exception) {
                    errClass = "LOCAL_ONLY_${e.javaClass.simpleName}"
                }

                callback(Result.success(SendResult(success = true, relayed = relayed, errorClass = errClass)))
            } catch (e: Exception) {
                callback(Result.success(SendResult(
                    success = false,
                    relayed = false,
                    errorClass = e.javaClass.simpleName
                )))
            }
        }
    }

    override fun getConversation(
        contactFingerprint: String,
        callback: (Result<List<DisplayMessage>>) -> Unit
    ) {
        scope.launch {
            try {
                val list = engine.readAllRecords().mapIndexed { idx, bytes ->
                    try {
                        parseJournalDisplayMessage(idx, String(bytes, Charsets.UTF_8), contactFingerprint)
                    } finally {
                        CryptoPrimitives.zeroize(bytes)
                    }
                }
                callback(Result.success(list))
            } catch (e: Exception) {
                callback(Result.failure(e))
            }
        }
    }

    override fun syncMessages(callback: (Result<List<DisplayMessage>>) -> Unit) {
        scope.launch {
            try {
                val adapter = engine.activeAdapter()
                    ?: return@launch callback(Result.success(emptyList()))
                val ownFp = adapter.getPublicIdentityFingerprint()

                val resp = transport.request("/api/v1/messages?recipient=$ownFp", "GET")
                if (resp.statusCode !in 200..299 || resp.body.isBlank()) {
                    return@launch callback(Result.success(emptyList()))
                }

                val arr = runCatching { JSONArray(resp.body.trim()) }.getOrNull()
                    ?: return@launch callback(Result.success(emptyList()))

                val newMessages = mutableListOf<DisplayMessage>()
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val id = obj.optString("id", "in-$i-${System.currentTimeMillis()}")
                    val sender = obj.optString("sender_identity", "")
                    val seq = obj.optLong("sequence", 0L)
                    val nonceB64 = obj.optString("nonce", "")
                    val packedB64 = obj.optString("ciphertext", "")
                    val createdAt = obj.optLong("created_at", System.currentTimeMillis())

                    if (sender.isEmpty() || nonceB64.isEmpty() || packedB64.isEmpty()) continue
                    if (seenIncomingIds.contains(id)) continue

                    val nonce = runCatching { Base64.decode(nonceB64, Base64.NO_WRAP) }.getOrNull() ?: continue
                    val packed = runCatching { Base64.decode(packedB64, Base64.NO_WRAP) }.getOrNull() ?: continue
                    if (packed.size <= 32) continue

                    val ephPub = packed.copyOfRange(0, 32)
                    val ct = packed.copyOfRange(32, packed.size)

                    val env = EncryptedEnvelope(
                        senderFingerprint = sender,
                        recipientFingerprint = ownFp,
                        sequence = seq,
                        ephemeralPubKey = ephPub,
                        nonce = nonce,
                        ciphertext = ct
                    )

                    val plaintext = runCatching { adapter.decryptMessage(env) }.getOrNull() ?: continue
                    val text = try {
                        String(plaintext, Charsets.UTF_8)
                    } finally {
                        CryptoPrimitives.zeroize(plaintext)
                    }

                    val journalRecordJson = JSONObject().apply {
                        put("id", id)
                        put("peer", sender)
                        put("sender", sender)
                        put("text", text)
                        put("ts", createdAt)
                        put("out", false)
                    }.toString().toByteArray(Charsets.UTF_8)

                    try {
                        engine.appendRecord(RecordType.DATA, journalRecordJson)
                    } finally {
                        CryptoPrimitives.zeroize(journalRecordJson)
                    }
                    seenIncomingIds.add(id)
                    newMessages.add(DisplayMessage(
                        messageId = id,
                        senderFingerprint = sender,
                        text = text,
                        timestampMs = createdAt,
                        isOutgoing = false
                    ))

                    runCatching {
                        transport.request("/api/v1/messages?id=$id&recipient=$ownFp", "DELETE")
                    }
                }

                callback(Result.success(newMessages))
            } catch (_: Exception) {
                callback(Result.success(emptyList()))
            }
        }
    }

    // ── Private helpers ──────────────────────────────────────────────────────

    private fun reloadSeenIncomingIds() {
        seenIncomingIds.clear()
        runCatching {
            engine.readAllRecords().forEach { bytes ->
                try {
                    val obj = runCatching { JSONObject(String(bytes, Charsets.UTF_8)) }.getOrNull()
                        ?: return@forEach
                    val id = obj.optString("id", "")
                    if (id.isNotEmpty() && !obj.optBoolean("out", true)) {
                        seenIncomingIds.add(id)
                    }
                } finally {
                    CryptoPrimitives.zeroize(bytes)
                }
            }
        }
    }

    private fun parseJournalDisplayMessage(idx: Int, raw: String, fallbackPeer: String): DisplayMessage {
        val obj = runCatching { JSONObject(raw) }.getOrNull()
        return if (obj != null && obj.has("text")) {
            DisplayMessage(
                messageId = obj.optString("id", "msg-$idx"),
                senderFingerprint = obj.optString("sender", fallbackPeer),
                text = obj.optString("text", raw),
                timestampMs = obj.optLong("ts", System.currentTimeMillis()),
                isOutgoing = obj.optBoolean("out", true)
            )
        } else {
            DisplayMessage(
                messageId = "msg-$idx",
                senderFingerprint = fallbackPeer,
                text = raw,
                timestampMs = System.currentTimeMillis(),
                isOutgoing = true
            )
        }
    }

    private fun publishOwnPrekeyAsync() {
        val adapter = engine.activeAdapter() ?: return
        val fp = adapter.getPublicIdentityFingerprint()
        val pkB64 = Base64.encodeToString(adapter.getPublicKeyBytes(), Base64.NO_WRAP)
        val label = activeDisplayName.ifBlank { "User-${fp.take(6)}" }
        scope.launch {
            runCatching {
                val body = JSONObject().apply {
                    put("identity_key", pkB64)
                    put("fingerprint", fp)
                    put("display_name", label)
                }.toString().toByteArray(Charsets.UTF_8)
                transport.request("/api/v1/prekeys?identity=$fp", "POST", body)
            }
        }
    }

    fun destroy() {
        engine.lockVault()
    }
}
