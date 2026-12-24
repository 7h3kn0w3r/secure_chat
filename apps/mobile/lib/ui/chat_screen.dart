import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../bridge/messenger_bridge.g.dart';
import 'unlock_screen.dart';

class ChatScreen extends StatefulWidget {
  final int currentDatasetLayer;
  final MessengerNativeApi api;

  const ChatScreen({
    super.key,
    required this.currentDatasetLayer,
    required this.api,
  });

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final TextEditingController _msgController = TextEditingController();
  final ScrollController _scrollController = ScrollController();
  final List<DisplayMessage> _messages = [];
  final Map<String, String> _peerNames = {};

  NetworkStatus? _netStatus;
  String? _ownFingerprint;
  String _activePeerFingerprint = 'self';
  String _activePeerLabel = 'Self-Test (Loopback)';
  Timer? _netPollTimer;
  Timer? _syncTimer;
  bool _isSending = false;
  bool _isLockingOrShredding = false;

  @override
  void initState() {
    super.initState();
    _loadInitialData();
    _startPolling();
  }

  Future<void> _loadInitialData() async {
    try {
      final sn = await widget.api.getOwnSafetyNumber();
      if (!mounted || _isLockingOrShredding) return;
      setState(() => _ownFingerprint = sn);
    } catch (_) {}

    if (!mounted || _isLockingOrShredding) return;
    try {
      final msgs = await widget.api.getConversation(_activePeerFingerprint);
      if (!mounted || _isLockingOrShredding) return;
      setState(() {
        _messages.clear();
        _messages.addAll(msgs);
      });
      _scrollToBottom();
    } catch (_) {}

    if (!mounted || _isLockingOrShredding) return;
    _refreshPeerDirectory();
  }

  void _startPolling() {
    _refreshNetworkStatus();
    _netPollTimer = Timer.periodic(const Duration(seconds: 6), (_) {
      if (_isLockingOrShredding) return;
      _refreshNetworkStatus();
      _refreshPeerDirectory();
    });

    // Poll every 2 seconds for snappy Wi-Fi LAN chat with friends
    _syncTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (_isLockingOrShredding) return;
      _syncIncoming();
    });
  }

  Future<void> _refreshNetworkStatus() async {
    if (_isLockingOrShredding) return;
    try {
      final ns = await widget.api.getNetworkStatus();
      if (!mounted || _isLockingOrShredding) return;
      setState(() => _netStatus = ns);
    } catch (_) {}
  }

  Future<void> _refreshPeerDirectory() async {
    if (_isLockingOrShredding) return;
    try {
      final peers = await widget.api.getOnlinePeers();
      if (!mounted || _isLockingOrShredding) return;
      setState(() {
        for (final p in peers) {
          if (p.name.isNotEmpty) {
            _peerNames[p.identity] = p.name;
          }
        }
      });
    } catch (_) {}
  }

  Future<void> _syncIncoming() async {
    if (_isLockingOrShredding) return;
    try {
      final incoming = await widget.api.syncMessages();
      if (!mounted || _isLockingOrShredding || incoming.isEmpty) return;
      setState(() => _messages.addAll(incoming));
      _scrollToBottom();
    } catch (_) {}
  }

  void _scrollToBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scrollController.hasClients) {
        _scrollController.animateTo(
          _scrollController.position.maxScrollExtent,
          duration: const Duration(milliseconds: 200),
          curve: Curves.easeOut,
        );
      }
    });
  }

  Future<void> _sendMessage() async {
    final text = _msgController.text.trim();
    if (text.isEmpty || _isSending || _isLockingOrShredding) return;

    setState(() => _isSending = true);
    _msgController.clear();

    try {
      final res = await widget.api.sendMessage(_activePeerFingerprint, text);
      if (!mounted || _isLockingOrShredding) return;

      setState(() {
        _isSending = false;
        if (res.success) {
          _messages.add(DisplayMessage(
            messageId: 'local-${DateTime.now().millisecondsSinceEpoch}',
            senderFingerprint: _ownFingerprint ?? 'self',
            text: text,
            timestampMs: DateTime.now().millisecondsSinceEpoch,
            isOutgoing: true,
          ));
          _scrollToBottom();
        }
      });

      if (res.success && !res.relayed && mounted && !_isLockingOrShredding) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Saved locally (relay offline).'),
            duration: Duration(seconds: 2),
          ),
        );
      } else if (!res.success && mounted && !_isLockingOrShredding) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Send failed: ${res.errorClass ?? "unknown"}'),
            backgroundColor: Colors.redAccent,
          ),
        );
      } else if (res.success && res.relayed && _activePeerFingerprint == 'self') {
        Future.delayed(const Duration(milliseconds: 250), () {
          if (mounted && !_isLockingOrShredding) _syncIncoming();
        });
      }
    } catch (e) {
      if (!mounted || _isLockingOrShredding) return;
      setState(() => _isSending = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Error: ${e.runtimeType}'),
          backgroundColor: Colors.redAccent,
        ),
      );
    }
  }

  void _clearSensitiveUiState() {
    _syncTimer?.cancel();
    _netPollTimer?.cancel();
    _messages.clear();
    _msgController.clear();
    _peerNames.clear();
    _ownFingerprint = null;
    _activePeerFingerprint = 'self';
    _activePeerLabel = 'Self-Test (Loopback)';
  }

  Future<void> _lockAndSwitchPassword() async {
    if (_isLockingOrShredding) return;
    _isLockingOrShredding = true;
    if (mounted) {
      setState(_clearSensitiveUiState);
    } else {
      _clearSensitiveUiState();
    }
    try {
      await widget.api.lockVault();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Vault lock could not be confirmed: ${e.runtimeType}'),
            backgroundColor: Colors.redAccent,
          ),
        );
      }
    }
    if (!mounted) return;
    Navigator.of(context).pushReplacement(
      MaterialPageRoute(builder: (_) => const UnlockScreen()),
    );
  }

  void _handleShred() {
    if (_isLockingOrShredding) return;
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Erase Active Data?'),
        content: const Text(
          'This attempts to overwrite the active key material and encrypted message store with random bytes '
          'and clear app-owned key buffers. Flash storage, backups, and immutable runtime copies '
          'may retain data, so physical erasure cannot be guaranteed.\n\n'
          'This action is irreversible.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: Colors.redAccent),
            onPressed: () async {
              Navigator.of(ctx).pop();
              if (_isLockingOrShredding) return;
              _isLockingOrShredding = true;
              if (mounted) {
                setState(_clearSensitiveUiState);
              } else {
                _clearSensitiveUiState();
              }
              try {
                await widget.api.shredLayer(widget.currentDatasetLayer);
              } catch (e) {
                if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(
                      content: Text('Erase operation failed: ${e.runtimeType}'),
                      backgroundColor: Colors.redAccent,
                    ),
                  );
                }
              }
              if (!mounted) return;
              Navigator.of(context).pushReplacement(
                MaterialPageRoute(builder: (_) => const UnlockScreen()),
              );
            },
            child: const Text('Confirm Erase'),
          ),
        ],
      ),
    );
  }

  Future<void> _showDoublePasswordAndSettingsDialog() async {
    if (_isLockingOrShredding) return;
    final primaryVerifyCtrl = TextEditingController();
    final newDecoyCtrl = TextEditingController();
    final newCriticalCtrl = TextEditingController();
    final urlCtrl = TextEditingController(
        text: _netStatus?.serverUrl ?? 'http://192.168.1.7:8080');
    try {
      final policy = widget.currentDatasetLayer == 0
          ? await widget.api.getWipePolicy()
          : null;
      bool wipeOnWrong = policy?.wipeOnWrongEnabled ?? false;
      int wipeThreshold = policy?.wipeWrongThreshold ?? 3;
      String? feedback;
      bool busy = false;

      if (!mounted || _isLockingOrShredding) return;
      await showDialog(
        context: context,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, setDialogState) => AlertDialog(
            title: const Text('Vault & Relay Settings'),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: Colors.black26,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: const Text(
                      'Transport: Direct LAN/Wi-Fi Relay',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                  if (widget.currentDatasetLayer == 0) ...[
                    const SizedBox(height: 14),
                    const Text(
                      'Rotate Backup & Emergency Passwords',
                      style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
                    ),
                    const SizedBox(height: 6),
                    TextField(
                      controller: primaryVerifyCtrl,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      decoration: const InputDecoration(
                        labelText: 'Verify Current Password',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: newDecoyCtrl,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      decoration: const InputDecoration(
                        labelText: 'New Backup Password',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: newCriticalCtrl,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      decoration: const InputDecoration(
                        labelText: 'New Emergency Password',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 6),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      title: const Text('Auto-wipe on wrong tries',
                          style: TextStyle(fontSize: 12)),
                      value: wipeOnWrong,
                      activeThumbColor: Colors.orangeAccent,
                      onChanged: (v) => setDialogState(() => wipeOnWrong = v),
                    ),
                    if (wipeOnWrong)
                      Wrap(
                        spacing: 6,
                        children: [1, 3, 5]
                            .map((n) => ChoiceChip(
                                  label: Text('$n try',
                                      style: const TextStyle(fontSize: 11)),
                                  selected: wipeThreshold == n,
                                  onSelected: (_) =>
                                      setDialogState(() => wipeThreshold = n),
                                ))
                            .toList(),
                      ),
                    const SizedBox(height: 6),
                    ElevatedButton(
                      onPressed: busy
                          ? null
                          : () async {
                              setDialogState(() {
                                busy = true;
                                feedback = null;
                              });
                              final currentPw = primaryVerifyCtrl.text;
                              final backupPw = newDecoyCtrl.text;
                              final emergencyPw = newCriticalCtrl.text;
                              String msg = '';
                              try {
                                if (backupPw.isNotEmpty) {
                                  final res = await widget.api
                                      .provisionSecondaryPasswords(
                                    currentPw,
                                    backupPw,
                                    emergencyPw,
                                  );
                                  msg = res.success
                                      ? 'Backup & emergency passwords saved.'
                                      : (res.errorMessage ?? 'Update failed');
                                }
                                if (currentPw.isNotEmpty) {
                                  final polOk =
                                      await widget.api.updateWipePolicy(
                                    currentPw,
                                    wipeOnWrong,
                                    wipeThreshold,
                                  );
                                  final polMsg = polOk
                                      ? 'Policy updated.'
                                      : 'Password verification failed.';
                                  msg = msg.isEmpty ? polMsg : '$msg $polMsg';
                                } else if (msg.isEmpty) {
                                  msg = 'Enter current password to update.';
                                }
                              } catch (e) {
                                msg = 'Update error: ${e.runtimeType}';
                              } finally {
                                primaryVerifyCtrl.clear();
                                newDecoyCtrl.clear();
                                newCriticalCtrl.clear();
                              }
                              if (!ctx.mounted) return;
                              setDialogState(() {
                                busy = false;
                                feedback = msg;
                              });
                            },
                      child: const Text('Save Security Settings'),
                    ),
                  ],
                  const Divider(height: 22),
                  const Text(
                    'Direct Relay Server URL',
                    style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: urlCtrl,
                    decoration: const InputDecoration(
                      hintText: 'http://192.168.1.7:8080',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    children: [
                      ActionChip(
                        label: const Text('Wi-Fi 192.168.1.7:8080',
                            style: TextStyle(fontSize: 11)),
                        onPressed: () => setDialogState(
                            () => urlCtrl.text = 'http://192.168.1.7:8080'),
                      ),
                      ActionChip(
                        label: const Text('USB 127.0.0.1:8080',
                            style: TextStyle(fontSize: 11)),
                        onPressed: () => setDialogState(
                            () => urlCtrl.text = 'http://127.0.0.1:8080'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  OutlinedButton(
                    onPressed: busy
                        ? null
                        : () async {
                            setDialogState(() => busy = true);
                            final ns =
                                await widget.api.setServerUrl(urlCtrl.text);
                            if (mounted && !_isLockingOrShredding) {
                              setState(() => _netStatus = ns);
                              _refreshPeerDirectory();
                            }
                            if (!ctx.mounted) return;
                            setDialogState(() {
                              busy = false;
                              feedback = ns.statusText;
                            });
                          },
                    child: const Text('Update & Test Relay'),
                  ),
                  if (feedback != null) ...[
                    const SizedBox(height: 10),
                    Text(
                      feedback!,
                      style: TextStyle(
                        fontSize: 12,
                        color: feedback!.contains('updated') ||
                                feedback!.contains('Connected')
                            ? Colors.greenAccent
                            : Colors.orangeAccent,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            actions: [
              TextButton.icon(
                icon: const Icon(Icons.swap_horiz),
                label: const Text('Lock & Switch Password'),
                onPressed: () {
                  Navigator.of(ctx).pop();
                  _lockAndSwitchPassword();
                },
              ),
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: const Text('Close'),
              ),
            ],
          ),
        ),
      );
    } finally {
      primaryVerifyCtrl.clear();
      newDecoyCtrl.clear();
      newCriticalCtrl.clear();
      primaryVerifyCtrl.dispose();
      newDecoyCtrl.dispose();
      newCriticalCtrl.dispose();
      urlCtrl.dispose();
    }
  }

  Future<void> _showPeerAndIdentityDialog() async {
    if (_isLockingOrShredding) return;
    final peerCtrl = TextEditingController(
        text: _activePeerFingerprint == 'self' ? '' : _activePeerFingerprint);
    final nickCtrl = TextEditingController();
    try {
      List<PeerSummary> peers = await widget.api.getOnlinePeers();
      bool loading = false;

      if (!mounted || _isLockingOrShredding) return;
      await showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) {
          final friends =
              peers.where((p) => p.identity != _ownFingerprint).toList();
          return AlertDialog(
            title: const Text('Friends & Identity'),
            content: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    'Your Fingerprint:',
                    style: TextStyle(fontSize: 12, color: Colors.grey),
                  ),
                  const SizedBox(height: 4),
                  SelectableText(
                    _ownFingerprint ?? 'Loading...',
                    style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 11,
                        color: Colors.tealAccent),
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: nickCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Your Display Name (e.g. Mostafa)',
                            border: OutlineInputBorder(),
                            isDense: true,
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      ElevatedButton(
                        onPressed: () async {
                          final n = nickCtrl.text.trim();
                          if (n.isEmpty) return;
                          await widget.api.setDisplayName(n);
                          setDialogState(() => loading = true);
                          peers = await widget.api.getOnlinePeers();
                          setDialogState(() => loading = false);
                        },
                        child: const Text('Set'),
                      ),
                    ],
                  ),
                  const Divider(height: 20),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Expanded(
                        child: Text(
                          'Friends Online on Wi-Fi Relay',
                          style: TextStyle(
                              fontWeight: FontWeight.bold, fontSize: 13),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      IconButton(
                        icon: loading
                            ? const SizedBox(
                                width: 16,
                                height: 16,
                                child: CircularProgressIndicator(strokeWidth: 2),
                              )
                            : const Icon(Icons.refresh, size: 18),
                        onPressed: () async {
                          setDialogState(() => loading = true);
                          peers = await widget.api.getOnlinePeers();
                          setDialogState(() => loading = false);
                        },
                      ),
                    ],
                  ),
                  if (friends.isEmpty)
                    const Padding(
                      padding: EdgeInsets.symmetric(vertical: 8),
                      child: Text(
                        'No other friends seen on relay yet.\nAsk them to open the app on the same Wi-Fi and tap Refresh.',
                        style: TextStyle(fontSize: 12, color: Colors.grey),
                      ),
                    )
                  else
                    ...friends.map((p) => ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: const Icon(Icons.person_outline,
                              color: Colors.tealAccent),
                          title: Text(p.name),
                          subtitle: Text(
                            '${p.identity.substring(0, p.identity.length.clamp(0, 16))}...',
                            style: const TextStyle(
                                fontFamily: 'monospace', fontSize: 11),
                          ),
                          trailing: const Icon(Icons.chat_bubble_outline,
                              size: 16),
                          onTap: () {
                            setState(() {
                              _peerNames[p.identity] = p.name;
                              _activePeerFingerprint = p.identity;
                              _activePeerLabel = p.name;
                            });
                            Navigator.of(ctx).pop();
                          },
                        )),
                  const Divider(height: 18),
                  TextField(
                    controller: peerCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Or paste recipient fingerprint',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () {
                  if (_ownFingerprint != null) {
                    Clipboard.setData(ClipboardData(text: _ownFingerprint!));
                  }
                },
                child: const Text('Copy Mine'),
              ),
              TextButton(
                onPressed: () {
                  setState(() {
                    _activePeerFingerprint = 'self';
                    _activePeerLabel = 'Self-Test (Loopback)';
                  });
                  Navigator.of(ctx).pop();
                },
                child: const Text('Self-Test'),
              ),
              ElevatedButton(
                onPressed: () {
                  final v = peerCtrl.text.trim();
                  setState(() {
                    if (v.isEmpty) {
                      _activePeerFingerprint = 'self';
                      _activePeerLabel = 'Self-Test (Loopback)';
                    } else {
                      _activePeerFingerprint = v;
                      _activePeerLabel =
                          _peerNames[v] ?? '${v.substring(0, v.length.clamp(0, 12))}...';
                    }
                  });
                  Navigator.of(ctx).pop();
                },
                child: const Text('Use Pasted'),
              ),
            ],
          );
        },
      ),
    );
    } finally {
      peerCtrl.dispose();
      nickCtrl.dispose();
    }
  }

  @override
  void dispose() {
    _clearSensitiveUiState();
    _msgController.dispose();
    _scrollController.dispose();
    if (!_isLockingOrShredding) {
      widget.api.lockVault().catchError((_) {});
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ns = _netStatus;
    final relayUp = ns?.isConnected ?? false;

    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Secure Chat',
              overflow: TextOverflow.ellipsis,
            ),
            Row(
              children: [
                Icon(
                  Icons.circle,
                  size: 9,
                  color: relayUp ? Colors.greenAccent : Colors.orangeAccent,
                ),
                const SizedBox(width: 5),
                Expanded(
                  child: Text(
                    ns?.statusText ?? 'Checking relay...',
                    style: const TextStyle(fontSize: 11, color: Colors.grey),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            ),
          ],
        ),
        actions: [
          IconButton(
            icon: const Icon(Icons.vpn_key_outlined, color: Colors.tealAccent),
            tooltip: 'Vault & Relay Settings',
            onPressed: _showDoublePasswordAndSettingsDialog,
          ),
          IconButton(
            icon: const Icon(Icons.group_outlined),
            tooltip: 'Friends & Identity',
            onPressed: _showPeerAndIdentityDialog,
          ),
          IconButton(
            icon: const Icon(Icons.lock_outline),
            tooltip: 'Lock & Switch Password',
            onPressed: _lockAndSwitchPassword,
          ),
          IconButton(
            icon: const Icon(Icons.delete_forever, color: Colors.redAccent),
            tooltip: 'Erase active data',
            onPressed: _handleShred,
          ),
        ],
      ),
      body: Column(
        children: [
          InkWell(
            onTap: _showPeerAndIdentityDialog,
            child: Container(
              width: double.infinity,
              color: Colors.black26,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
              child: Row(
                children: [
                  const Icon(Icons.person_search_outlined,
                      size: 16, color: Colors.tealAccent),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      'To: $_activePeerLabel  (tap to pick friend)',
                      style:
                          const TextStyle(fontSize: 12, color: Colors.white70),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  InkWell(
                    onTap: _syncIncoming,
                    child: const Padding(
                      padding: EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                      child: Row(
                        children: [
                          Icon(Icons.sync, size: 14, color: Colors.tealAccent),
                          SizedBox(width: 3),
                          Text('Sync',
                              style: TextStyle(
                                  fontSize: 11.5, color: Colors.tealAccent)),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          Expanded(
            child: _messages.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24.0),
                      child: Text(
                        'No messages yet.\n'
                        'Tap the Friends icon above to pick a friend on Wi-Fi (${_netStatus?.serverUrl ?? "192.168.1.7:8080"}),\n'
                        'or lock the vault to switch passwords.',
                        textAlign: TextAlign.center,
                        style: const TextStyle(color: Colors.grey),
                      ),
                    ),
                  )
                : ListView.builder(
                    controller: _scrollController,
                    padding: const EdgeInsets.all(12),
                    itemCount: _messages.length,
                    itemBuilder: (ctx, idx) {
                      final m = _messages[idx];
                      final senderLabel = m.isOutgoing
                          ? null
                          : (_peerNames[m.senderFingerprint] ??
                              'From ${m.senderFingerprint.substring(0, m.senderFingerprint.length.clamp(0, 8))}');
                      return Align(
                        alignment: m.isOutgoing
                            ? Alignment.centerRight
                            : Alignment.centerLeft,
                        child: Container(
                          constraints: BoxConstraints(
                            maxWidth: MediaQuery.of(context).size.width * 0.78,
                          ),
                          margin: const EdgeInsets.symmetric(vertical: 4),
                          padding: const EdgeInsets.symmetric(
                              horizontal: 14, vertical: 10),
                          decoration: BoxDecoration(
                            color: m.isOutgoing
                                ? Colors.teal[800]
                                : Colors.grey[850],
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              if (senderLabel != null)
                                Padding(
                                  padding: const EdgeInsets.only(bottom: 3),
                                  child: Text(
                                    senderLabel,
                                    style: const TextStyle(
                                        fontSize: 10.5,
                                        color: Colors.tealAccent),
                                  ),
                                ),
                              Text(
                                m.text,
                                style: const TextStyle(fontSize: 15),
                              ),
                            ],
                          ),
                        ),
                      );
                    },
                  ),
          ),
          SafeArea(
            top: false,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              color: const Color(0xFF1E1E1E),
              child: Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _msgController,
                      minLines: 1,
                      maxLines: 4,
                      decoration: InputDecoration(
                        hintText: 'Message $_activePeerLabel...',
                        border: InputBorder.none,
                      ),
                      onSubmitted: (_) => _sendMessage(),
                    ),
                  ),
                  _isSending
                      ? const SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : IconButton(
                          icon:
                              const Icon(Icons.send, color: Colors.tealAccent),
                          onPressed: _sendMessage,
                        ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
