package chat.secure.messenger

import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * MainActivity — Secure Chat entry point (ADR-001).
 *
 * Security requirements enforced here:
 * 1. FLAG_SECURE — prevents OS screenshots, screen-recording, and task-switcher previews.
 * 2. MethodChannel registration — wires Dart UI calls to MessengerBridgeImpl (Kotlin).
 *    All security-critical logic (crypto, networking, storage) stays in Kotlin.
 *    Dart receives ONLY display strings and public identifiers.
 */
class MainActivity : FlutterActivity() {

    private var bridge: MessengerBridgeImpl? = null
    private val channelName = "chat.secure.messenger/native"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // ADR-001: Enforce FLAG_SECURE across all UI surfaces
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        val impl = MessengerBridgeImpl(applicationContext)
        bridge = impl

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getVaultStatus" -> {
                        impl.getVaultStatus { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { vs ->
                                        result.success(mapOf(
                                            "isInitialized" to vs.isInitialized,
                                            "serverUrl" to vs.serverUrl
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("STATUS_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "setupVault" -> {
                        val primary = call.argument<String>("primaryPassphrase") ?: ""
                        val secondary = call.argument<String>("secondaryPassphrase") ?: ""
                        val critical = call.argument<String>("criticalPassphrase") ?: ""
                        val serverUrl = call.argument<String>("serverUrl") ?: ""
                        val wipeOnWrong = call.argument<Boolean>("wipeOnWrongEnabled") ?: false
                        val wipeThreshold = (call.argument<Int>("wipeWrongThreshold") ?: 1).toLong()
                        val initialDecoyText = call.argument<String>("initialDecoyText") ?: ""
                        impl.setupVault(
                            primary,
                            secondary,
                            critical,
                            serverUrl,
                            wipeOnWrong,
                            wipeThreshold,
                            initialDecoyText
                        ) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { r ->
                                        result.success(mapOf(
                                            "success" to r.success,
                                            "datasetLayer" to r.datasetLayer.toInt(),
                                            "errorMessage" to r.errorMessage
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("SETUP_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "getWipePolicy" -> {
                        impl.getWipePolicy { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { p ->
                                        result.success(mapOf(
                                            "wipeOnWrongEnabled" to p.wipeOnWrongEnabled,
                                            "wipeWrongThreshold" to p.wipeWrongThreshold.toInt()
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("POLICY_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "updateWipePolicy" -> {
                        val primary = call.argument<String>("primaryPassphrase") ?: ""
                        val wipeOnWrong = call.argument<Boolean>("wipeOnWrongEnabled") ?: false
                        val wipeThreshold = (call.argument<Int>("wipeWrongThreshold") ?: 1).toLong()
                        impl.updateWipePolicy(primary, wipeOnWrong, wipeThreshold) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { ok -> result.success(ok) },
                                    onFailure = { e -> result.error("POLICY_ERROR", e.message, null) }
                                )
                            }
                        }
                    }

                    "unlockVault" -> {
                        val passphrase = call.argument<String>("passphrase") ?: ""
                        impl.unlockVault(passphrase) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { r ->
                                        result.success(mapOf(
                                            "success" to r.success,
                                            "datasetLayer" to r.datasetLayer.toInt(),
                                            "errorMessage" to r.errorMessage
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("UNLOCK_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "provisionSecondaryPasswords" -> {
                        val primary = call.argument<String>("primaryPassphrase") ?: ""
                        val secondary = call.argument<String>("secondaryPassphrase") ?: ""
                        val critical = call.argument<String>("criticalPassphrase") ?: ""
                        impl.provisionSecondaryPasswords(primary, secondary, critical) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { r ->
                                        result.success(mapOf(
                                            "success" to r.success,
                                            "datasetLayer" to r.datasetLayer.toInt(),
                                            "errorMessage" to r.errorMessage
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("SECONDARY_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "lockVault" -> {
                        impl.lockVault()
                        result.success(null)
                    }

                    "shredLayer" -> {
                        val layer = (call.argument<Int>("layer") ?: 0).toLong()
                        impl.shredLayer(layer)
                        result.success(null)
                    }

                    "resetAllVaults" -> {
                        impl.resetAllVaults()
                        result.success(null)
                    }

                    "setServerUrl" -> {
                        val url = call.argument<String>("serverUrl") ?: ""
                        impl.setServerUrl(url) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { ns ->
                                        result.success(mapOf(
                                            "isConnected" to ns.isConnected,
                                            "statusText" to ns.statusText,
                                            "serverUrl" to ns.serverUrl
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("URL_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "getNetworkStatus" -> {
                        impl.getNetworkStatus { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { ns ->
                                        result.success(mapOf(
                                            "isConnected" to ns.isConnected,
                                            "statusText" to ns.statusText,
                                            "serverUrl" to ns.serverUrl
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("NET_STATUS_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "getOwnSafetyNumber" -> {
                        impl.getOwnSafetyNumber { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { sn -> result.success(sn) },
                                    onFailure = { e -> result.error("SN_ERROR", e.message, null) }
                                )
                            }
                        }
                    }

                    "setDisplayName" -> {
                        val name = call.argument<String>("displayName") ?: ""
                        impl.setDisplayName(name) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { result.success(null) },
                                    onFailure = { e -> result.error("NAME_ERROR", e.message, null) }
                                )
                            }
                        }
                    }

                    "getOnlinePeers" -> {
                        impl.getOnlinePeers { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { peers ->
                                        result.success(peers.map { p ->
                                            mapOf(
                                                "identity" to p.identity,
                                                "name" to p.name,
                                                "lastSeenMs" to p.lastSeenMs
                                            )
                                        })
                                    },
                                    onFailure = { e -> result.error("PEERS_ERROR", e.message, null) }
                                )
                            }
                        }
                    }

                    "sendMessage" -> {
                        val recipient = call.argument<String>("recipientFingerprint") ?: ""
                        val text = call.argument<String>("messageText") ?: ""
                        impl.sendMessage(recipient, text) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { sr ->
                                        result.success(mapOf(
                                            "success" to sr.success,
                                            "relayed" to sr.relayed,
                                            "errorClass" to sr.errorClass
                                        ))
                                    },
                                    onFailure = { e ->
                                        result.error("SEND_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "getConversation" -> {
                        val fp = call.argument<String>("contactFingerprint") ?: ""
                        impl.getConversation(fp) { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { msgs ->
                                        result.success(msgs.map { m ->
                                            mapOf(
                                                "messageId" to m.messageId,
                                                "senderFingerprint" to m.senderFingerprint,
                                                "text" to m.text,
                                                "timestampMs" to m.timestampMs,
                                                "isOutgoing" to m.isOutgoing
                                            )
                                        })
                                    },
                                    onFailure = { e ->
                                        result.error("CONV_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    "syncMessages" -> {
                        impl.syncMessages { res ->
                            runOnUiThread {
                                res.fold(
                                    onSuccess = { msgs ->
                                        result.success(msgs.map { m ->
                                            mapOf(
                                                "messageId" to m.messageId,
                                                "senderFingerprint" to m.senderFingerprint,
                                                "text" to m.text,
                                                "timestampMs" to m.timestampMs,
                                                "isOutgoing" to m.isOutgoing
                                            )
                                        })
                                    },
                                    onFailure = { e ->
                                        result.error("SYNC_ERROR", e.message, null)
                                    }
                                )
                            }
                        }
                    }

                    else -> result.notImplemented()
                }
            }
    }

    override fun onDestroy() {
        bridge?.destroy()
        bridge = null
        super.onDestroy()
    }
}
