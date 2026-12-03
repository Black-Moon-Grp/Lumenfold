import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import 'config_builder.dart';
import 'relay.dart';
import 'vault.dart';

const tunChannel = MethodChannel('lumenfold/tun');

class LumenfoldApp extends StatelessWidget {
  const LumenfoldApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Lumenfold',
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF14342C),
          primary: const Color(0xFF14342C),
          secondary: const Color(0xFFA8843D),
          surface: const Color(0xFFF7F3EA),
        ),
        scaffoldBackgroundColor: const Color(0xFFF3EFE6),
        fontFamily: 'Georgia',
      ),
      home: const Gate(),
    );
  }
}

class Gate extends StatefulWidget {
  const Gate({super.key});

  @override
  State<Gate> createState() => _GateState();
}

class _GateState extends State<Gate> {
  Profile? _profile;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final profile = await TokenVault().read();
      if (mounted) setState(() { _profile = profile; _loading = false; });
    } catch (_) {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(body: Center(child: Text('Opening the local vault…')));
    }
    if (_profile == null) {
      return LoginScreen(onSaved: (profile) => setState(() => _profile = profile));
    }
    return HomeScreen(
      profile: _profile!,
      onSignOut: () async {
        await TokenVault().clear();
        if (mounted) setState(() => _profile = null);
      },
    );
  }
}

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key, required this.onSaved});
  final ValueChanged<Profile> onSaved;

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _server = TextEditingController(text: 'http://127.0.0.1:8741');
  final _token = TextEditingController();
  String? _error;
  bool _busy = false;

  @override
  void dispose() {
    _server.dispose();
    _token.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    setState(() { _busy = true; _error = null; });
    final profile = Profile(server: _server.text.trim(), token: _token.text.trim());
    try {
      final api = RelayApi(profile.server, profile.token);
      await api.send('GET', '/api/v1/client/me');
      await TokenVault().write(profile);
      widget.onSaved(profile);
    } on RelayException catch (error) {
      setState(() => _error = error.message);
    } catch (_) {
      setState(() => _error = 'The relay did not answer. Check the address and token.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: ListView(
            padding: const EdgeInsets.all(24),
            children: [
              const FoldMark(),
              const SizedBox(height: 12),
              Text('Lumenfold', style: Theme.of(context).textTheme.headlineLarge),
              const SizedBox(height: 8),
              const Text('Exits are shown by alias only. This device never receives upstream addresses or credentials.'),
              const SizedBox(height: 18),
              TextField(controller: _server, decoration: const InputDecoration(labelText: 'Relay address')),
              const SizedBox(height: 12),
              TextField(controller: _token, decoration: const InputDecoration(labelText: 'Access token'), obscureText: true),
              if (_error != null) ...[
                const SizedBox(height: 12),
                Text(_error!, style: const TextStyle(color: Color(0xFF8D3A2F))),
              ],
              const SizedBox(height: 18),
              FilledButton(
                onPressed: _busy ? null : _submit,
                child: Text(_busy ? 'Checking…' : 'Connect'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.profile, required this.onSignOut});
  final Profile profile;
  final Future<void> Function() onSignOut;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  late final RelayApi _api = RelayApi(widget.profile.server, widget.profile.token);
  final LocalProxy _proxy = LocalProxy();
  List<ExitChoice> _exits = [];
  final Map<int, String> _notes = {};
  String _mode = 'split';
  bool _shell = false;
  bool _busy = false;
  String? _error;
  String? _sessionId;
  String? _relayPassword;
  int? _relayPort;
  bool _tls = false;
  List<String> _pins = const [];
  int? _selected;
  bool _androidTunUp = false;
  Timer? _heartbeat;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _heartbeat?.cancel();
    unawaited(_proxy.stop());
    super.dispose();
  }

  /// Leases expire after the server's session TTL without a heartbeat.
  void _startHeartbeat() {
    _heartbeat?.cancel();
    _heartbeat = Timer.periodic(const Duration(seconds: 30), (_) async {
      final id = _sessionId;
      if (id == null) return;
      try {
        await _api.send('POST', '/api/v1/client/heartbeat', {'session_id': id});
      } on RelayException catch (error) {
        if (error.status == 401 || error.status == 403 || error.status == 404) {
          if (mounted) setState(() => _error = error.message);
          await _stop();
        }
      } catch (_) {}
    });
  }

  Uri get _relayUri => Uri.parse(widget.profile.server);

  Future<void> _ensureSession() async {
    if (_sessionId != null && _relayPassword != null && _relayPort != null) return;
    final opened = await _api.send('POST', '/api/v1/client/session', {'device_id': 'flutter-${Platform.operatingSystem}'});
    _sessionId = opened['session_id']?.toString();
    _relayPassword = opened['relay_password']?.toString();
    _relayPort = (opened['relay_port'] as num?)?.toInt();
    _tls = opened['tls'] == true;
    final pins = opened['relay_pins'];
    _pins = pins is List ? pins.map((item) => item.toString()).toList() : const [];
    _exits = _readExits(opened['exits']);
  }

  List<ExitChoice> _readExits(Object? raw) {
    if (raw is! List) return [];
    return raw.whereType<Map>().map((item) => ExitChoice.fromJson(Map<String, dynamic>.from(item))).toList();
  }

  Future<void> _refresh() async {
    setState(() => _busy = true);
    try {
      final me = await _api.send('GET', '/api/v1/client/me');
      setState(() {
        _exits = _readExits(me['exits']);
        _error = _exits.isEmpty ? 'No exits are published yet.' : null;
      });
    } on RelayException catch (error) {
      setState(() => _error = error.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _select(ExitChoice exit) async {
    setState(() { _busy = true; _error = null; });
    try {
      await _ensureSession();
      await _api.send('POST', '/api/v1/client/select', {'session_id': _sessionId, 'exit_id': exit.id});
      _startHeartbeat();
      if (Platform.isAndroid) {
        final note = await _startAndroidTunnel();
        if (note != null) {
          setState(() => _error = note);
          return;
        }
        setState(() => _selected = exit.id);
        return;
      }
      await _proxy.start(
        relayHost: _relayUri.host,
        relayPort: _relayPort!,
        password: _relayPassword!,
        tls: _tls,
        pinSha256: _pins,
        xrayBin: Platform.environment['XRAY_BIN'] ?? (Platform.isWindows ? 'xray.exe' : 'xray'),
      );
      if (_mode == 'system') {
        final note = await setSystemProxy(enabled: true, httpPort: _proxy.httpPort, socksPort: _proxy.socksPort);
        if (note != null) setState(() => _error = note);
      }
      if (_mode == 'tun') {
        final note = await _startTun();
        if (note != null) setState(() => _error = note);
      }
      setState(() => _selected = exit.id);
    } on RelayException catch (error) {
      setState(() => _error = error.message);
    } catch (_) {
      setState(() => _error = 'The local proxy did not start. Install Xray and set XRAY_BIN.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Android runs the core in-process inside the VpnService. The config goes
  /// over the method channel in memory and is never written to disk.
  Future<String?> _startAndroidTunnel() async {
    if (_androidTunUp) return null;
    try {
      final granted = await tunChannel.invokeMethod<bool>('prepare');
      if (granted != true) return 'VPN permission was not granted.';
      final config = buildAndroidTunConfig(
        relayHost: _relayUri.host,
        relayPort: _relayPort!,
        password: _relayPassword!,
        socksPort: _proxy.socksPort,
        httpPort: _proxy.httpPort,
        tls: _tls,
        pinSha256: _pins,
      );
      final started = await tunChannel.invokeMethod<Map>('start', {'config': jsonEncode(config)});
      if (started?['ok'] != true) return started?['error']?.toString() ?? 'Tunnel start failed.';
      for (var i = 0; i < 20; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 250));
        final status = await tunChannel.invokeMethod<Map>('status');
        if (status?['running'] == true) {
          _androidTunUp = true;
          return null;
        }
        final error = status?['error'];
        if (error != null) return 'Tunnel start failed ($error).';
      }
      return 'Tunnel did not come up.';
    } on MissingPluginException {
      return 'This build has no tunnel channel.';
    } on PlatformException catch (error) {
      return error.message ?? 'Tunnel start failed.';
    }
  }

  Future<String?> _startTun() async {
    if (!(Platform.isAndroid || Platform.isIOS)) {
      return startDesktopTun(socksPort: _proxy.socksPort);
    }
    try {
      final granted = await tunChannel.invokeMethod<bool>('prepare');
      if (granted != true) return 'VPN permission was not granted.';
      final result = await tunChannel.invokeMethod<Map>('start');
      final ok = result?['ok'] == true;
      if (!ok) {
        return result?['error']?.toString() ?? 'The tunnel extension is not linked. See docs/PLATFORMS.md.';
      }
      return null;
    } on MissingPluginException {
      return 'This build has no tunnel channel.';
    } on PlatformException catch (error) {
      return error.message ?? 'Tunnel start failed.';
    }
  }

  Future<void> _stop() async {
    _heartbeat?.cancel();
    _heartbeat = null;
    _androidTunUp = false;
    if (_mode == 'system') {
      await setSystemProxy(enabled: false, httpPort: _proxy.httpPort, socksPort: _proxy.socksPort);
    }
    if (_shell) {
      await setShellProxy(enabled: false, httpPort: _proxy.httpPort, socksPort: _proxy.socksPort);
      _shell = false;
    }
    if (Platform.isAndroid || Platform.isIOS) {
      try { await tunChannel.invokeMethod('stop'); } catch (_) {}
    }
    await _proxy.stop();
    if (_sessionId != null) {
      try { await _api.send('POST', '/api/v1/client/logout', {'session_id': _sessionId}); } catch (_) {}
    }
    _sessionId = null;
    _relayPassword = null;
    if (mounted) setState(() => _selected = null);
  }

  Future<void> _ping(List<ExitChoice> targets) async {
    setState(() => _busy = true);
    try {
      for (final exit in targets) {
        await _select(exit);
        final sample = await measureThroughProxy(
          httpPort: _proxy.httpPort,
          target: Uri.parse('https://www.gstatic.com/generate_204'),
        );
        _notes[exit.id] = sample.ok ? 'Your network ${sample.latencyMs} ms' : 'Ping failed';
        if (mounted) setState(() {});
      }
    } catch (_) {
      setState(() => _error = 'Ping needs a running local proxy and a path through the relay.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _speed(ExitChoice exit) async {
    setState(() => _busy = true);
    try {
      await _select(exit);
      final sample = await measureThroughProxy(
        httpPort: _proxy.httpPort,
        target: Uri.parse('https://speed.cloudflare.com/__down?bytes=1000000'),
        download: true,
      );
      final mbps = ((sample.bytesPerSecond ?? 0) * 8) / 1000000;
      _notes[exit.id] = sample.ok ? 'Download ${mbps.toStringAsFixed(2)} Mb/s' : 'Speed test failed';
    } catch (_) {
      setState(() => _error = 'Speed test did not complete.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _toggleShell(bool value) async {
    final note = await setShellProxy(enabled: value, httpPort: _proxy.httpPort, socksPort: _proxy.socksPort);
    setState(() { _shell = value && note == null; _error = note; });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Lumenfold'),
        actions: [
          IconButton(onPressed: _busy ? null : _refresh, icon: const Icon(Icons.refresh)),
          IconButton(
            onPressed: () async { await _stop(); await widget.onSignOut(); },
            icon: const Icon(Icons.logout),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text('Iranian networks and .ir names stay direct. Everything else uses the exit you pick.'),
          const SizedBox(height: 12),
          if (Platform.isAndroid)
            const Text('Android sends the whole device through the Lumenfold VPN.')
          else ...[
          SegmentedButton<String>(
            segments: const [
              ButtonSegment(value: 'split', label: Text('Split')),
              ButtonSegment(value: 'system', label: Text('System')),
              ButtonSegment(value: 'tun', label: Text('TUN')),
            ],
            selected: {_mode},
            onSelectionChanged: (value) => setState(() => _mode = value.first),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Include shell traffic'),
            subtitle: const Text('Writes http_proxy, https_proxy, and all_proxy for new terminals. .ir stays in no_proxy.'),
            value: _shell,
            onChanged: _busy ? null : _toggleShell,
          ),
          ],
          if (_selected != null) Text('Using exit $_selected · SOCKS 127.0.0.1:${_proxy.socksPort} · HTTP 127.0.0.1:${_proxy.httpPort}'),
          if (_error != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(_error!, style: const TextStyle(color: Color(0xFF8D3A2F)))),
          const SizedBox(height: 8),
          OutlinedButton(onPressed: _busy || _exits.isEmpty ? null : () => _ping(_exits), child: const Text('Ping all from this network')),
          const SizedBox(height: 8),
          if (_exits.isEmpty && !_busy) const Text('No exits are published yet.'),
          ..._exits.map((exit) => Card(
            child: ListTile(
              title: Text(exit.alias),
              subtitle: Text('${exit.location} · relay latency ${exit.latencyMs == null ? "—" : "${exit.latencyMs!.round()} ms"}${_notes[exit.id] == null ? "" : "\n${_notes[exit.id]}"}'),
              trailing: _selected == exit.id ? const Icon(Icons.check) : null,
              onTap: _busy ? null : () => _select(exit),
            ),
          )),
          ..._exits.map((exit) => Wrap(
            spacing: 8,
            children: [
              TextButton(onPressed: _busy ? null : () => _ping([exit]), child: Text('Ping ${exit.alias}')),
              TextButton(onPressed: _busy ? null : () => _speed(exit), child: Text('Speed ${exit.alias}')),
            ],
          )),
        ],
      ),
    );
  }
}

class FoldMark extends StatelessWidget {
  const FoldMark({super.key});

  @override
  Widget build(BuildContext context) {
    return CustomPaint(size: const Size(64, 64), painter: _FoldPainter());
  }
}

class _FoldPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final background = Paint()..color = const Color(0xFF14342C);
    canvas.drawRRect(RRect.fromRectAndRadius(Offset.zero & size, const Radius.circular(14)), background);
    canvas.drawPath(_band(8, 16, 46, 16, 40, 28, 8, 28), Paint()..color = const Color(0xFFE7C98A));
    canvas.drawPath(_band(14, 30, 54, 30, 48, 42, 8, 42), Paint()..color = const Color(0xFFF6F1E6));
    canvas.drawPath(_band(8, 44, 46, 44, 40, 56, 4, 56), Paint()..color = const Color(0xFF1F6B58));
  }

  Path _band(double x1, double y1, double x2, double y2, double x3, double y3, double x4, double y4) {
    return Path()
      ..moveTo(x1, y1)
      ..lineTo(x2, y2)
      ..lineTo(x3, y3)
      ..lineTo(x4, y4)
      ..close();
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

void main() {
  runApp(const LumenfoldApp());
}
