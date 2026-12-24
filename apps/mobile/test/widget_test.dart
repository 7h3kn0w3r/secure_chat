import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_chat/bridge/messenger_bridge.g.dart';
import 'package:secure_chat/ui/chat_screen.dart';
import 'package:secure_chat/ui/unlock_screen.dart';

class _FakeMessengerApi extends MessengerNativeApi {
  final VaultStatus status;
  final Completer<List<DisplayMessage>>? delayedConversation;
  bool lockCalled = false;

  _FakeMessengerApi({
    VaultStatus? status,
    this.delayedConversation,
  }) : status = status ??
            VaultStatus(
              isInitialized: true,
              serverUrl: 'http://192.168.1.7:8080',
            );

  @override
  Future<VaultStatus> getVaultStatus() async => status;

  @override
  Future<NetworkStatus> getNetworkStatus() async => NetworkStatus(
        isConnected: false,
        statusText: 'Relay Offline (Local Vault Ready)',
        serverUrl: 'http://192.168.1.7:8080',
      );

  @override
  Future<String> getOwnSafetyNumber() async => 'abcdef1234567890';

  @override
  Future<List<PeerSummary>> getOnlinePeers() async => [];

  @override
  Future<List<DisplayMessage>> getConversation(String arg_contactFingerprint) async {
    if (delayedConversation != null) return delayedConversation!.future;
    return [];
  }

  @override
  Future<List<DisplayMessage>> syncMessages() async => [];

  @override
  Future<void> lockVault() async {
    lockCalled = true;
  }

  @override
  Future<void> shredLayer(int arg_layer) async {}
}

List<String> _collectVisibleTexts(WidgetTester tester) {
  final texts = <String>[];
  for (final element in find.byType(Text).evaluate()) {
    final widget = element.widget as Text;
    final value = widget.data ?? widget.textSpan?.toPlainText();
    if (value != null && value.isNotEmpty) texts.add(value);
  }
  return texts;
}

void main() {
  testWidgets('Unlock screen shows exactly one password field when initialized',
      (WidgetTester tester) async {
    final api = _FakeMessengerApi(
      status: VaultStatus(
        isInitialized: true,
        serverUrl: 'http://192.168.1.7:8080',
      ),
    );
    await tester.pumpWidget(MaterialApp(home: UnlockScreen(api: api)));
    await tester.pumpAndSettle();

    expect(find.byType(TextField), findsOneWidget);
    final field = tester.widget<TextField>(find.byType(TextField));
    expect(field.obscureText, isTrue);
  });

  testWidgets('Layer A and Layer B chat screens show identical visible text',
      (WidgetTester tester) async {
    final apiA = _FakeMessengerApi();
    await tester.pumpWidget(
      MaterialApp(home: ChatScreen(currentDatasetLayer: 0, api: apiA)),
    );
    await tester.pump(const Duration(milliseconds: 50));
    final textsA = _collectVisibleTexts(tester);

    final apiB = _FakeMessengerApi();
    await tester.pumpWidget(
      MaterialApp(home: ChatScreen(currentDatasetLayer: 1, api: apiB)),
    );
    await tester.pump(const Duration(milliseconds: 50));
    final textsB = _collectVisibleTexts(tester);

    expect(textsA, equals(textsB));

    const forbidden = [
      'Layer A',
      'Layer B',
      'Primary',
      'Decoy',
      'Hidden',
      'SLOT',
      'AEAD journal',
    ];
    for (final text in textsA) {
      for (final term in forbidden) {
        expect(
          text.toLowerCase().contains(term.toLowerCase()),
          isFalse,
          reason: 'Found forbidden term "$term" in "$text"',
        );
      }
    }
  });

  testWidgets('No messages reappear after lock when late async results arrive',
      (WidgetTester tester) async {
    final convCompleter = Completer<List<DisplayMessage>>();
    final api = _FakeMessengerApi(delayedConversation: convCompleter);

    await tester.pumpWidget(
      MaterialApp(home: ChatScreen(currentDatasetLayer: 0, api: api)),
    );
    await tester.pump();

    // Tap lock before getConversation finishes
    await tester.tap(find.byTooltip('Lock & Switch Password'));
    await tester.pump();

    expect(api.lockCalled, isTrue);

    // Late async response arrives after lock started
    convCompleter.complete([
      DisplayMessage(
        messageId: 'late-1',
        senderFingerprint: 'peer',
        text: 'SECRET_MUST_NOT_APPEAR',
        timestampMs: 1,
        isOutgoing: false,
      ),
    ]);
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.text('SECRET_MUST_NOT_APPEAR'), findsNothing);
  });
}
