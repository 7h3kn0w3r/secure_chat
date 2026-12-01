// Pigeon specification for the Secure Chat UI/Native boundary (ADR-001).
// Dart receives decrypted display strings only. No key material, raw sockets,
// direct crypto primitives, or direct SQLCipher access in Dart.

import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(PigeonOptions(
  dartOut: 'lib/bridge/messenger_bridge.g.dart',
  kotlinOut: 'android/app/src/main/kotlin/chat/secure/messenger/MessengerBridge.g.kt',
  kotlinOptions: KotlinOptions(package: 'chat.secure.messenger'),
))

class VaultStatus {
  final bool isInitialized;
  final String serverUrl;

  VaultStatus({required this.isInitialized, required this.serverUrl});
}

class UnlockResponse {
  final bool success;
  final int datasetLayer; // 0=Primary (Layer A), 1=Hidden/Decoy (Layer B), -1=Locked
  final String? errorMessage; // Generic on failure (indistinguishable)

  UnlockResponse({required this.success, required this.datasetLayer, this.errorMessage});
}

class NetworkStatus {
  final bool isConnected;
  final String statusText;
  final String serverUrl;

  NetworkStatus({
    required this.isConnected,
    required this.statusText,
    required this.serverUrl,
  });
}

class DisplayMessage {
  final String messageId;
  final String senderFingerprint;
  final String text;
  final int timestampMs;
  final bool isOutgoing;

  DisplayMessage({
    required this.messageId,
    required this.senderFingerprint,
    required this.text,
    required this.timestampMs,
    required this.isOutgoing,
  });
}

class SendResult {
  final bool success;
  final bool relayed;
  final String? errorClass;

  SendResult({required this.success, required this.relayed, this.errorClass});
}

class PeerSummary {
  final String identity;
  final String name;
  final int lastSeenMs;

  PeerSummary({required this.identity, required this.name, required this.lastSeenMs});
}

class WipePolicy {
  final bool wipeOnWrongEnabled;
  final int wipeWrongThreshold;

  WipePolicy({
    required this.wipeOnWrongEnabled,
    required this.wipeWrongThreshold,
  });
}

@HostApi()
abstract class MessengerNativeApi {
  @async
  VaultStatus getVaultStatus();

  @async
  UnlockResponse setupVault(
    String primaryPassphrase,
    String secondaryPassphrase,
    String criticalPassphrase,
    String serverUrl,
    bool wipeOnWrongEnabled,
    int wipeWrongThreshold,
    String initialDecoyText,
  );

  @async
  UnlockResponse unlockVault(String passphrase);

  @async
  UnlockResponse provisionSecondaryPasswords(
    String primaryPassphrase,
    String secondaryPassphrase,
    String criticalPassphrase,
  );

  @async
  WipePolicy getWipePolicy();

  @async
  bool updateWipePolicy(
    String primaryPassphrase,
    bool wipeOnWrongEnabled,
    int wipeWrongThreshold,
  );

  void lockVault();

  void shredLayer(int layer);

  void resetAllVaults();

  @async
  NetworkStatus setServerUrl(String serverUrl);

  @async
  NetworkStatus getNetworkStatus();

  @async
  String getOwnSafetyNumber();

  @async
  void setDisplayName(String displayName);

  @async
  List<PeerSummary> getOnlinePeers();

  @async
  SendResult sendMessage(String recipientFingerprint, String messageText);

  @async
  List<DisplayMessage> getConversation(String contactFingerprint);

  @async
  List<DisplayMessage> syncMessages();
}
