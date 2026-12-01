// Generated-contract Dart bridge matching MessengerBridge.g.kt (ADR-001).
// Dart receives ONLY display strings, status flags, and public fingerprints.
// No key material, raw sockets, or crypto primitives cross this boundary.

import 'package:flutter/services.dart';

class VaultStatus {
  final bool isInitialized;
  final String serverUrl;

  VaultStatus({
    required this.isInitialized,
    required this.serverUrl,
  });

  factory VaultStatus.fromMap(Map<Object?, Object?> map) {
    return VaultStatus(
      isInitialized: (map['isInitialized'] as bool?) ?? false,
      serverUrl: (map['serverUrl'] as String?) ?? 'http://127.0.0.1:8080',
    );
  }
}

class UnlockResponse {
  final bool success;
  final int datasetLayer; // 0=Primary (Layer A), 1=Hidden/Decoy (Layer B)
  final String? errorMessage;

  UnlockResponse({
    required this.success,
    required this.datasetLayer,
    this.errorMessage,
  });

  factory UnlockResponse.fromMap(Map<Object?, Object?> map) {
    return UnlockResponse(
      success: (map['success'] as bool?) ?? false,
      datasetLayer: (map['datasetLayer'] as int?) ?? -1,
      errorMessage: map['errorMessage'] as String?,
    );
  }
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

  factory NetworkStatus.fromMap(Map<Object?, Object?> map) {
    return NetworkStatus(
      isConnected: (map['isConnected'] as bool?) ?? false,
      statusText: (map['statusText'] as String?) ?? 'Local Vault Only',
      serverUrl: (map['serverUrl'] as String?) ?? 'http://127.0.0.1:8080',
    );
  }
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

  factory DisplayMessage.fromMap(Map<Object?, Object?> map) {
    return DisplayMessage(
      messageId: (map['messageId'] as String?) ?? '',
      senderFingerprint: (map['senderFingerprint'] as String?) ?? '',
      text: (map['text'] as String?) ?? '',
      timestampMs: (map['timestampMs'] as int?) ?? 0,
      isOutgoing: (map['isOutgoing'] as bool?) ?? false,
    );
  }
}

class SendResult {
  final bool success;
  final bool relayed;
  final String? errorClass;

  SendResult({
    required this.success,
    required this.relayed,
    this.errorClass,
  });

  factory SendResult.fromMap(Map<Object?, Object?> map) {
    return SendResult(
      success: (map['success'] as bool?) ?? false,
      relayed: (map['relayed'] as bool?) ?? false,
      errorClass: map['errorClass'] as String?,
    );
  }
}

class PeerSummary {
  final String identity;
  final String name;
  final int lastSeenMs;

  PeerSummary({
    required this.identity,
    required this.name,
    required this.lastSeenMs,
  });

  factory PeerSummary.fromMap(Map<Object?, Object?> map) {
    return PeerSummary(
      identity: (map['identity'] as String?) ?? '',
      name: (map['name'] as String?) ?? '',
      lastSeenMs: (map['lastSeenMs'] as int?) ?? 0,
    );
  }
}

class WipePolicy {
  final bool wipeOnWrongEnabled;
  final int wipeWrongThreshold;

  WipePolicy({
    required this.wipeOnWrongEnabled,
    required this.wipeWrongThreshold,
  });

  factory WipePolicy.fromMap(Map<Object?, Object?> map) {
    return WipePolicy(
      wipeOnWrongEnabled: (map['wipeOnWrongEnabled'] as bool?) ?? false,
      wipeWrongThreshold: (map['wipeWrongThreshold'] as int?) ?? 1,
    );
  }
}

class MessengerNativeApi {
  static const MethodChannel _channel =
      MethodChannel('chat.secure.messenger/native');

  /// Query whether the dual-slot vault container has already been initialized.
  Future<VaultStatus> getVaultStatus() async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'getVaultStatus',
    );
    return VaultStatus.fromMap(result ?? {});
  }

  /// Create the 1 MiB random-filled container and provision up to 3 passwords:
  /// - [primaryPassphrase]  (Layer A — Real)
  /// - [secondaryPassphrase] (Layer B — Normal Fake, preserves Layer A)
  /// - [criticalPassphrase]  (Layer B — Critical Panic, wipes Layer A permanently!)
  Future<UnlockResponse> setupVault(
    String primaryPassphrase,
    String secondaryPassphrase,
    String criticalPassphrase,
    String serverUrl, {
    bool wipeOnWrongEnabled = false,
    int wipeWrongThreshold = 1,
    String initialDecoyText = '',
  }) async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'setupVault',
      {
        'primaryPassphrase': primaryPassphrase,
        'secondaryPassphrase': secondaryPassphrase,
        'criticalPassphrase': criticalPassphrase,
        'serverUrl': serverUrl,
        'wipeOnWrongEnabled': wipeOnWrongEnabled,
        'wipeWrongThreshold': wipeWrongThreshold,
        'initialDecoyText': initialDecoyText,
      },
    );
    return UnlockResponse.fromMap(result ?? {});
  }

  /// Unlock Slot 0 (Layer A), Slot 1 (Normal Layer B), or Slot 2 (Critical -> wipes A, opens B).
  Future<UnlockResponse> unlockVault(String passphrase) async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'unlockVault',
      {'passphrase': passphrase},
    );
    return UnlockResponse.fromMap(result ?? {});
  }

  /// Authorize with Primary Password A and update Layer B Normal + Critical passwords.
  Future<UnlockResponse> provisionSecondaryPasswords(
    String primaryPassphrase,
    String secondaryPassphrase,
    String criticalPassphrase,
  ) async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'provisionSecondaryPasswords',
      {
        'primaryPassphrase': primaryPassphrase,
        'secondaryPassphrase': secondaryPassphrase,
        'criticalPassphrase': criticalPassphrase,
      },
    );
    return UnlockResponse.fromMap(result ?? {});
  }

  /// Fetch current Wrong-Password Auto-Wipe policy.
  Future<WipePolicy> getWipePolicy() async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'getWipePolicy',
    );
    return WipePolicy.fromMap(result ?? {});
  }

  /// Update Wrong-Password Auto-Wipe policy (requires Primary Password verification).
  Future<bool> updateWipePolicy(
    String primaryPassphrase,
    bool wipeOnWrongEnabled,
    int wipeWrongThreshold,
  ) async {
    final result = await _channel.invokeMethod<bool>(
      'updateWipePolicy',
      {
        'primaryPassphrase': primaryPassphrase,
        'wipeOnWrongEnabled': wipeOnWrongEnabled,
        'wipeWrongThreshold': wipeWrongThreshold,
      },
    );
    return result ?? false;
  }

  /// Lock vault and zeroize in-memory key material.
  Future<void> lockVault() async {
    await _channel.invokeMethod<void>('lockVault');
  }

  /// Crypto-shred the specified vault layer (0=Primary, 1=Decoy).
  Future<void> shredLayer(int layer) async {
    await _channel.invokeMethod<void>('shredLayer', {'layer': layer});
  }

  /// Wipe all container & journal files with CSPRNG entropy (full reset).
  Future<void> resetAllVaults() async {
    await _channel.invokeMethod<void>('resetAllVaults');
  }

  /// Update the direct relay server URL.
  Future<NetworkStatus> setServerUrl(String serverUrl) async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'setServerUrl',
      {'serverUrl': serverUrl},
    );
    return NetworkStatus.fromMap(result ?? {});
  }

  /// Check direct HTTP/HTTPS backend connectivity.
  Future<NetworkStatus> getNetworkStatus() async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'getNetworkStatus',
    );
    return NetworkStatus.fromMap(result ?? {});
  }

  /// Return the active layer's SHA-256 identity fingerprint.
  Future<String> getOwnSafetyNumber() async {
    final result = await _channel.invokeMethod<String>('getOwnSafetyNumber');
    return result ?? '';
  }

  /// Set display name for the currently unlocked layer on the relay directory.
  Future<void> setDisplayName(String displayName) async {
    await _channel.invokeMethod<void>(
      'setDisplayName',
      {'displayName': displayName},
    );
  }

  /// Fetch public peer directory from the LAN/direct relay.
  Future<List<PeerSummary>> getOnlinePeers() async {
    final raw = await _channel.invokeMethod<List<Object?>>('getOnlinePeers');
    return (raw ?? [])
        .whereType<Map<Object?, Object?>>()
        .map(PeerSummary.fromMap)
        .toList();
  }

  /// Encrypt message (X25519 + AES-256-GCM), persist to active layer's AEAD journal,
  /// and relay over DirectTransport when reachable.
  Future<SendResult> sendMessage(
    String recipientFingerprint,
    String messageText,
  ) async {
    final result = await _channel.invokeMethod<Map<Object?, Object?>>(
      'sendMessage',
      {
        'recipientFingerprint': recipientFingerprint,
        'messageText': messageText,
      },
    );
    return SendResult.fromMap(result ?? {});
  }

  /// Load all messages stored in the active layer's AEAD journal.
  Future<List<DisplayMessage>> getConversation(
    String contactFingerprint,
  ) async {
    final raw = await _channel.invokeMethod<List<Object?>>(
      'getConversation',
      {'contactFingerprint': contactFingerprint},
    );
    return (raw ?? [])
        .whereType<Map<Object?, Object?>>()
        .map(DisplayMessage.fromMap)
        .toList();
  }

  /// Poll backend over DirectTransport for incoming encrypted messages.
  Future<List<DisplayMessage>> syncMessages() async {
    final raw = await _channel.invokeMethod<List<Object?>>('syncMessages');
    return (raw ?? [])
        .whereType<Map<Object?, Object?>>()
        .map(DisplayMessage.fromMap)
        .toList();
  }
}
