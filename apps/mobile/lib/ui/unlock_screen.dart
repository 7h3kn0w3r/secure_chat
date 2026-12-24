import 'package:flutter/material.dart';
import '../bridge/messenger_bridge.g.dart';
import 'chat_screen.dart';

class UnlockScreen extends StatefulWidget {
  final MessengerNativeApi? api;

  const UnlockScreen({super.key, this.api});

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  late final MessengerNativeApi _api = widget.api ?? MessengerNativeApi();

  bool _isLoading = true;
  bool _isInitialized = false;
  bool _isBusy = false;
  String? _errorText;

  // 3-Password Setup Controllers
  final TextEditingController _primaryCtrl = TextEditingController();
  final TextEditingController _secondaryCtrl = TextEditingController();
  final TextEditingController _criticalCtrl = TextEditingController();
  final TextEditingController _decoySeedCtrl = TextEditingController(
      text: 'Hey, are we still meeting at 7?\nYes! See you at the cafe.');
  final TextEditingController _serverCtrl =
      TextEditingController(text: 'http://192.168.1.7:8080');

  bool _enableLayerB = true;
  bool _enableCritical = true;
  bool _wipeOnWrongEnabled = false;
  int _wipeWrongThreshold = 3;

  bool _showPrimary = false;
  bool _showSecondary = false;
  bool _showCritical = false;
  bool _showAdvancedServer = false;

  // Unlock controller (Single indistinguishable prompt)
  final TextEditingController _unlockCtrl = TextEditingController();
  bool _showUnlock = false;

  @override
  void initState() {
    super.initState();
    _loadVaultStatus();
  }

  Future<void> _loadVaultStatus() async {
    try {
      final status = await _api.getVaultStatus();
      if (!mounted) return;
      setState(() {
        _isInitialized = status.isInitialized;
        if (status.serverUrl.isNotEmpty) {
          _serverCtrl.text = status.serverUrl;
        }
        _isLoading = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _isInitialized = false;
        _isLoading = false;
      });
    }
  }

  Future<void> _handleSetup() async {
    if (_isBusy) return;
    final p1 = _primaryCtrl.text;
    final p2 = _enableLayerB ? _secondaryCtrl.text : '';
    final p3 = (_enableLayerB && _enableCritical) ? _criticalCtrl.text : '';
    final server = _serverCtrl.text.trim();

    if (p1.isEmpty) {
      setState(() => _errorText = 'Please enter Password 1 (Layer A — Primary).');
      return;
    }
    if (_enableLayerB && p2.isEmpty) {
      setState(() =>
          _errorText = 'Please enter Password 2 (Layer B — Normal Fake) or disable Layer B.');
      return;
    }
    if (_enableLayerB && p1 == p2) {
      setState(() =>
          _errorText = 'Password 1 (Layer A) and Password 2 (Layer B) must be different.');
      return;
    }
    if (_enableLayerB && _enableCritical) {
      if (p3.isEmpty) {
        setState(() =>
            _errorText = 'Please enter Password 3 (Critical Wipe-A) or disable it.');
        return;
      }
      if (p3 == p1 || p3 == p2) {
        setState(() =>
            _errorText = 'Password 3 (Critical) must differ from both Password 1 and Password 2.');
        return;
      }
    }

    setState(() {
      _isBusy = true;
      _errorText = null;
    });

    try {
      final res = await _api.setupVault(
        p1,
        p2,
        p3,
        server,
        wipeOnWrongEnabled: _wipeOnWrongEnabled,
        wipeWrongThreshold: _wipeWrongThreshold,
        initialDecoyText: _enableLayerB ? _decoySeedCtrl.text : '',
      );
      if (!mounted) return;
      setState(() => _isBusy = false);

      if (res.success) {
        _primaryCtrl.clear();
        _secondaryCtrl.clear();
        _criticalCtrl.clear();
        Navigator.of(context).pushReplacement(
          MaterialPageRoute(
            builder: (_) => ChatScreen(
              currentDatasetLayer: res.datasetLayer,
              api: _api,
            ),
          ),
        );
      } else {
        setState(() => _errorText = res.errorMessage ?? 'Setup failed');
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _errorText = 'Setup error: ${e.runtimeType}';
      });
    }
  }

  Future<void> _handleUnlock() async {
    if (_isBusy) return;
    final passphrase = _unlockCtrl.text;
    if (passphrase.isEmpty) return;

    setState(() {
      _isBusy = true;
      _errorText = null;
    });

    try {
      final res = await _api.unlockVault(passphrase);
      if (!mounted) return;
      setState(() => _isBusy = false);

      if (res.success) {
        _unlockCtrl.clear();
        Navigator.of(context).pushReplacement(
          MaterialPageRoute(
            builder: (_) => ChatScreen(
              currentDatasetLayer: res.datasetLayer,
              api: _api,
            ),
          ),
        );
      } else {
        setState(() {
          _errorText = res.errorMessage ?? 'Invalid passphrase';
        });
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _errorText = 'Unlock error: ${e.runtimeType}';
      });
    } finally {
      if (mounted) _unlockCtrl.clear();
    }
  }

  Future<void> _confirmResetVault() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Reset & Wipe All Vaults?'),
        content: const Text(
          'This attempts to overwrite the complete vault container and both journals with '
          'random bytes before resetting. Flash storage, backups, filesystem snapshots, and '
          'runtime copies may retain data; physical erasure cannot be guaranteed.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(backgroundColor: Colors.redAccent),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Wipe & Reset'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      setState(() {
        _isBusy = true;
        _errorText = null;
      });
      try {
        await _api.resetAllVaults();
        if (!mounted) return;
        _unlockCtrl.clear();
        _primaryCtrl.clear();
        _secondaryCtrl.clear();
        _criticalCtrl.clear();
        setState(() {
          _isInitialized = false;
          _isBusy = false;
          _errorText = null;
        });
      } catch (e) {
        if (!mounted) return;
        setState(() {
          _isBusy = false;
          _errorText = 'Reset wipe failed: ${e.runtimeType}. Do not assume all data was erased.';
        });
        await _loadVaultStatus();
      }
    }
  }

  @override
  void dispose() {
    _primaryCtrl.dispose();
    _secondaryCtrl.dispose();
    _criticalCtrl.dispose();
    _decoySeedCtrl.dispose();
    _serverCtrl.dispose();
    _unlockCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }

    return Scaffold(
      appBar: AppBar(
        title: Text(_isInitialized
            ? 'Secure Chat — Unlock Vault'
            : 'Secure Chat — 3-Password Setup'),
        actions: [
          if (_isInitialized)
            IconButton(
              icon: const Icon(Icons.restart_alt, color: Colors.grey),
              tooltip: 'Reset all vaults',
              onPressed: _isBusy ? null : _confirmResetVault,
            ),
        ],
      ),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20.0),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: _isInitialized ? _buildUnlockForm() : _buildSetupForm(),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSetupForm() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Icon(Icons.enhanced_encryption_outlined,
            size: 56, color: Colors.tealAccent),
        const SizedBox(height: 12),
        const Text(
          '3-Password Hidden Vault',
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 6),
        const Text(
          '1) Password A -> Real Chats (Layer A)\n'
          '2) Password B -> Fake Chats (Layer B, keeps A safe)\n'
          '3) Critical Password -> Opens Layer B + attempts to wipe Layer A',
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 12, color: Colors.grey, height: 1.35),
        ),
        const SizedBox(height: 20),

        // 1. Password A (Primary)
        TextField(
          controller: _primaryCtrl,
          obscureText: !_showPrimary,
          enableSuggestions: false,
          autocorrect: false,
          decoration: InputDecoration(
            labelText: '1. Primary Password (Layer A — Real Data)',
            prefixIcon: const Icon(Icons.lock_outline, color: Colors.tealAccent),
            suffixIcon: IconButton(
              icon:
                  Icon(_showPrimary ? Icons.visibility_off : Icons.visibility),
              onPressed: () => setState(() => _showPrimary = !_showPrimary),
            ),
            border: const OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 14),

        // 2. Password B (Normal Fake) + Cover messages
        Card(
          color: const Color(0xFF1A2424),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
            side: BorderSide(
              color: _enableLayerB
                  ? Colors.tealAccent.withValues(alpha: 0.45)
                  : Colors.grey.withValues(alpha: 0.3),
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.all(12.0),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text(
                    '2. Normal Layer B Password (Fake Data)',
                    style:
                        TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
                  ),
                  subtitle: const Text(
                    'Opens Fake Layer B without erasing Layer A (for managing fake chats).',
                    style: TextStyle(fontSize: 11.5, color: Colors.grey),
                  ),
                  value: _enableLayerB,
                  activeThumbColor: Colors.tealAccent,
                  onChanged: (v) => setState(() => _enableLayerB = v),
                ),
                if (_enableLayerB) ...[
                  const SizedBox(height: 6),
                  TextField(
                    controller: _secondaryCtrl,
                    obscureText: !_showSecondary,
                    enableSuggestions: false,
                    autocorrect: false,
                    decoration: InputDecoration(
                      labelText: 'Layer B Password (Keeps Layer A intact)',
                      prefixIcon: const Icon(Icons.layers_outlined),
                      suffixIcon: IconButton(
                        icon: Icon(_showSecondary
                            ? Icons.visibility_off
                            : Icons.visibility),
                        onPressed: () =>
                            setState(() => _showSecondary = !_showSecondary),
                      ),
                      border: const OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _decoySeedCtrl,
                    maxLines: 2,
                    decoration: const InputDecoration(
                      labelText: 'Initial Fake Cover Chats in Layer B',
                      hintText: 'One message per line...',
                      border: OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),

        // 3. Password C (Critical Panic -> Opens B + Shreds A)
        if (_enableLayerB)
          Card(
            color: const Color(0xFF2B1818),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(10),
              side: BorderSide(
                color: _enableCritical
                    ? Colors.redAccent.withValues(alpha: 0.65)
                    : Colors.grey.withValues(alpha: 0.3),
              ),
            ),
            child: Padding(
              padding: const EdgeInsets.all(12.0),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text(
                      '3. Critical Panic Password (Attempts Layer A Wipe)',
                      style: TextStyle(
                          fontSize: 13.5, fontWeight: FontWeight.w600),
                    ),
                    subtitle: const Text(
                      'Opens the SAME Layer B while attempting to overwrite Layer A key material and journal. Flash erasure is not guaranteed.',
                      style: TextStyle(fontSize: 11.5, color: Colors.grey),
                    ),
                    value: _enableCritical,
                    activeThumbColor: Colors.redAccent,
                    onChanged: (v) => setState(() => _enableCritical = v),
                  ),
                  if (_enableCritical) ...[
                    const SizedBox(height: 6),
                    TextField(
                      controller: _criticalCtrl,
                      obscureText: !_showCritical,
                      enableSuggestions: false,
                      autocorrect: false,
                      decoration: InputDecoration(
                        labelText: 'Critical Password (Opens B + Attempts A Wipe)',
                        prefixIcon: const Icon(Icons.warning_amber_rounded,
                            color: Colors.redAccent),
                        suffixIcon: IconButton(
                          icon: Icon(_showCritical
                              ? Icons.visibility_off
                              : Icons.visibility),
                          onPressed: () =>
                              setState(() => _showCritical = !_showCritical),
                        ),
                        border: const OutlineInputBorder(),
                      ),
                    ),
                  ],
                  const Divider(height: 16),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    title: const Text(
                      'Optional: Also wipe Layer A after wrong password tries',
                      style: TextStyle(fontSize: 12),
                    ),
                    value: _wipeOnWrongEnabled,
                    activeThumbColor: Colors.orangeAccent,
                    onChanged: (v) =>
                        setState(() => _wipeOnWrongEnabled = v),
                  ),
                  if (_wipeOnWrongEnabled)
                    Wrap(
                      spacing: 8,
                      children: [1, 3, 5]
                          .map((n) => ChoiceChip(
                                label: Text(
                                  '$n wrong ${n == 1 ? "try" : "tries"}',
                                  style: const TextStyle(fontSize: 11),
                                ),
                                selected: _wipeWrongThreshold == n,
                                onSelected: (_) =>
                                    setState(() => _wipeWrongThreshold = n),
                              ))
                          .toList(),
                    ),
                ],
              ),
            ),
          ),

        const SizedBox(height: 8),
        TextButton.icon(
          onPressed: () =>
              setState(() => _showAdvancedServer = !_showAdvancedServer),
          icon: Icon(_showAdvancedServer
              ? Icons.expand_less
              : Icons.settings_ethernet),
          label: Text(_showAdvancedServer
              ? 'Hide Relay Server Setting'
              : 'Direct Relay URL (${_serverCtrl.text})'),
        ),
        if (_showAdvancedServer) ...[
          const SizedBox(height: 6),
          TextField(
            controller: _serverCtrl,
            decoration: const InputDecoration(
              labelText: 'Direct Relay Server URL',
              hintText: 'http://192.168.1.7:8080',
              prefixIcon: Icon(Icons.dns_outlined),
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            children: [
              ActionChip(
                label: const Text('Wi-Fi LAN (192.168.1.7:8080)',
                    style: TextStyle(fontSize: 11)),
                onPressed: () => setState(
                    () => _serverCtrl.text = 'http://192.168.1.7:8080'),
              ),
              ActionChip(
                label: const Text('USB Local (127.0.0.1:8080)',
                    style: TextStyle(fontSize: 11)),
                onPressed: () =>
                    setState(() => _serverCtrl.text = 'http://127.0.0.1:8080'),
              ),
            ],
          ),
        ],
        if (_errorText != null) ...[
          const SizedBox(height: 12),
          Text(
            _errorText!,
            textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.redAccent, fontSize: 13),
          ),
        ],
        const SizedBox(height: 18),
        ElevatedButton.icon(
          style: ElevatedButton.styleFrom(
            padding: const EdgeInsets.symmetric(vertical: 14),
            backgroundColor: Colors.teal[700],
            foregroundColor: Colors.white,
          ),
          onPressed: _isBusy ? null : _handleSetup,
          icon: _isBusy
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(
                      strokeWidth: 2, color: Colors.white),
                )
              : const Icon(Icons.shield),
          label: Text(_isBusy ? 'Deriving Argon2id Keys...' : 'Create Vault'),
        ),
      ],
    );
  }

  Widget _buildUnlockForm() {
    return Column(
      mainAxisAlignment: MainAxisAlignment.center,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Icon(Icons.shield_outlined, size: 72, color: Colors.tealAccent),
        const SizedBox(height: 20),
        const Text(
          'Enter Vault Passphrase',
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 8),
        const Text(
          'Enter your passphrase to unlock. Wrong passphrases are indistinguishable.',
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 13, color: Colors.grey),
        ),
        const SizedBox(height: 24),
        TextField(
          controller: _unlockCtrl,
          obscureText: !_showUnlock,
          enableSuggestions: false,
          autocorrect: false,
          decoration: InputDecoration(
            labelText: 'Passphrase',
            prefixIcon: const Icon(Icons.key),
            suffixIcon: IconButton(
              icon:
                  Icon(_showUnlock ? Icons.visibility_off : Icons.visibility),
              onPressed: () => setState(() => _showUnlock = !_showUnlock),
            ),
            border: const OutlineInputBorder(),
            errorText: _errorText,
          ),
          onSubmitted: (_) => _handleUnlock(),
        ),
        const SizedBox(height: 20),
        ElevatedButton.icon(
          style: ElevatedButton.styleFrom(
            padding: const EdgeInsets.symmetric(vertical: 14),
            backgroundColor: Colors.teal[700],
            foregroundColor: Colors.white,
          ),
          onPressed: _isBusy ? null : _handleUnlock,
          icon: _isBusy
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(
                      strokeWidth: 2, color: Colors.white),
                )
              : const Icon(Icons.lock_open),
          label: Text(_isBusy ? 'Unlocking (Argon2id)...' : 'Unlock Volume'),
        ),
      ],
    );
  }
}
