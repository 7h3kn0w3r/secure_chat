package chat.secure.messenger

/** Aligned Pigeon interface for MessengerNativeApi (ADR-001). */

data class VaultStatus(
    val isInitialized: Boolean,
    val serverUrl: String
)

data class UnlockResponse(
    val success: Boolean,
    val datasetLayer: Long,
    val errorMessage: String? = null
)

data class NetworkStatus(
    val isConnected: Boolean,
    val statusText: String,
    val serverUrl: String
)

data class DisplayMessage(
    val messageId: String,
    val senderFingerprint: String,
    val text: String,
    val timestampMs: Long,
    val isOutgoing: Boolean
)

data class SendResult(
    val success: Boolean,
    val relayed: Boolean,
    val errorClass: String? = null
)

data class PeerSummary(
    val identity: String,
    val name: String,
    val lastSeenMs: Long
)

data class WipePolicySummary(
    val wipeOnWrongEnabled: Boolean,
    val wipeWrongThreshold: Long
)

interface MessengerNativeApi {
    fun getVaultStatus(callback: (Result<VaultStatus>) -> Unit)
    fun setupVault(
        primaryPassphrase: String,
        secondaryPassphrase: String,
        criticalPassphrase: String,
        serverUrl: String,
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Long,
        initialDecoyText: String,
        callback: (Result<UnlockResponse>) -> Unit
    )
    fun unlockVault(passphrase: String, callback: (Result<UnlockResponse>) -> Unit)
    fun provisionSecondaryPasswords(
        primaryPassphrase: String,
        secondaryPassphrase: String,
        criticalPassphrase: String,
        callback: (Result<UnlockResponse>) -> Unit
    )
    fun getWipePolicy(callback: (Result<WipePolicySummary>) -> Unit)
    fun updateWipePolicy(
        primaryPassphrase: String,
        wipeOnWrongEnabled: Boolean,
        wipeWrongThreshold: Long,
        callback: (Result<Boolean>) -> Unit
    )
    fun lockVault()
    fun shredLayer(layer: Long)
    fun resetAllVaults()
    fun setServerUrl(serverUrl: String, callback: (Result<NetworkStatus>) -> Unit)
    fun getNetworkStatus(callback: (Result<NetworkStatus>) -> Unit)
    fun getOwnSafetyNumber(callback: (Result<String>) -> Unit)
    fun setDisplayName(displayName: String, callback: (Result<Unit>) -> Unit)
    fun getOnlinePeers(callback: (Result<List<PeerSummary>>) -> Unit)
    fun sendMessage(
        recipientFingerprint: String,
        messageText: String,
        callback: (Result<SendResult>) -> Unit
    )
    fun getConversation(
        contactFingerprint: String,
        callback: (Result<List<DisplayMessage>>) -> Unit
    )
    fun syncMessages(callback: (Result<List<DisplayMessage>>) -> Unit)
}
