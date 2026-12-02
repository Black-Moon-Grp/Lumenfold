import 'dart:convert';
import 'dart:io';

import 'config_builder.dart';

class RelayException implements Exception {
  RelayException(this.message, this.status);
  final String message;
  final int status;
  @override
  String toString() => message;
}

class ExitChoice {
  ExitChoice({
    required this.id,
    required this.alias,
    required this.location,
    required this.status,
    this.latencyMs,
  });

  final int id;
  final String alias;
  final String location;
  final String status;
  final double? latencyMs;

  factory ExitChoice.fromJson(Map<String, dynamic> json) {
    final safe = sanitizeExit(json);
    return ExitChoice(
      id: (safe['id'] as num).toInt(),
      alias: safe['alias']?.toString() ?? 'Unnamed exit',
      location: safe['location']?.toString() ?? 'Unlisted',
      status: safe['status']?.toString() ?? 'active',
      latencyMs: safe['latency_ms'] is num ? (safe['latency_ms'] as num).toDouble() : null,
    );
  }
}

class RelayApi {
  RelayApi(this.baseUrl, this.token);
  final String baseUrl;
  final String token;

  Uri _uri(String path) {
    final root = baseUrl.endsWith('/') ? baseUrl.substring(0, baseUrl.length - 1) : baseUrl;
    return Uri.parse('$root$path');
  }

  Future<Map<String, dynamic>> send(String method, String path, [Map<String, dynamic>? body]) async {
    final client = HttpClient();
    try {
      final request = await client.openUrl(method, _uri(path));
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.add(utf8.encode(jsonEncode(body)));
      }
      final response = await request.close().timeout(const Duration(seconds: 30));
      final text = await response.transform(utf8.decoder).join();
      final decoded = text.isEmpty ? <String, dynamic>{} : jsonDecode(text);
      final payload = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{'detail': 'Unexpected response'};
      if (response.statusCode >= 400) {
        throw RelayException(payload['detail']?.toString() ?? 'Request failed', response.statusCode);
      }
      return payload;
    } finally {
      client.close(force: true);
    }
  }
}

class LocalProxy {
  Process? process;
  File? configFile;
  int socksPort = 10821;
  int httpPort = 10822;

  bool get running => process != null;

  Future<void> start({
    required String relayHost,
    required int relayPort,
    required String password,
    required bool tls,
    required String xrayBin,
    List<String> pinSha256 = const [],
  }) async {
    await stop();
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        Directory.systemTemp.path;
    final dir = Directory('$home/.config/lumenfold');
    await dir.create(recursive: true);
    final file = File('${dir.path}/client-xray.json');
    final config = buildClientConfig(
      relayHost: relayHost,
      relayPort: relayPort,
      password: password,
      socksPort: socksPort,
      httpPort: httpPort,
      tls: tls,
      pinSha256: pinSha256,
    );
    await file.writeAsString(jsonEncode(config));
    if (!Platform.isWindows) {
      await Process.run('chmod', ['600', file.path]);
    }
    configFile = file;
    final env = Map<String, String>.from(Platform.environment);
    final assets = Platform.environment['XRAY_LOCATION_ASSET'];
    if (assets != null && assets.isNotEmpty) {
      env['XRAY_LOCATION_ASSET'] = assets;
    }
    process = await Process.start(xrayBin, ['run', '-c', file.path], environment: env);
  }

  Future<void> stop() async {
    await stopDesktopTun();
    final current = process;
    process = null;
    if (current != null) {
      current.kill();
      await current.exitCode.timeout(const Duration(seconds: 3), onTimeout: () => -1);
    }
    final file = configFile;
    configFile = null;
    if (file != null && file.existsSync()) {
      await file.delete();
    }
  }
}

Future<String?> setShellProxy({required bool enabled, required int httpPort, required int socksPort}) async {
  if (Platform.isAndroid || Platform.isIOS) {
    return 'Shell environment variables are a desktop feature.';
  }
  final home = Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
  if (home == null) return 'Home directory is not set.';
  final dir = Directory('$home/.config/lumenfold');
  await dir.create(recursive: true);
  final script = File('${dir.path}/proxy-env.sh');
  if (!enabled) {
    if (script.existsSync()) await script.delete();
    await _stripRc(home);
    return null;
  }
  final snippet = '''
# >>> lumenfold >>>
export http_proxy=http://127.0.0.1:$httpPort
export https_proxy=http://127.0.0.1:$httpPort
export all_proxy=socks5://127.0.0.1:$socksPort
export no_proxy=localhost,127.0.0.1,.ir
# <<< lumenfold <<<
''';
  await script.writeAsString(snippet);
  if (!Platform.isWindows) {
    await Process.run('chmod', ['600', script.path]);
  }
  final source = '. "${script.path}"';
  for (final name in ['.bashrc', '.zshrc', '.profile']) {
    final rc = File('$home/$name');
    if (name != '.bashrc' && !rc.existsSync()) continue;
    final text = rc.existsSync() ? await rc.readAsString() : '';
    if (!text.contains(source)) {
      await rc.writeAsString('$text${text.endsWith('\n') || text.isEmpty ? '' : '\n'}$source\n');
    }
  }
  return null;
}

Future<void> _stripRc(String home) async {
  for (final name in ['.bashrc', '.zshrc', '.profile']) {
    final rc = File('$home/$name');
    if (!rc.existsSync()) continue;
    final kept = (await rc.readAsString()).split('\n').where((line) => !line.contains('lumenfold/proxy-env.sh')).join('\n');
    await rc.writeAsString(kept.endsWith('\n') || kept.isEmpty ? kept : '$kept\n');
  }
}

Process? _tunProcess;

Future<void> stopDesktopTun() async {
  final current = _tunProcess;
  _tunProcess = null;
  if (current == null) return;
  current.kill();
  await current.exitCode.timeout(const Duration(seconds: 3), onTimeout: () => -1);
}

Future<String?> startDesktopTun({required int socksPort}) async {
  if (Platform.isAndroid || Platform.isIOS) return null;
  await stopDesktopTun();
  final home = Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'] ?? Directory.systemTemp.path;
  final dir = Directory('$home/.config/lumenfold');
  await dir.create(recursive: true);
  final file = File('${dir.path}/tun-singbox.json');
  await file.writeAsString(jsonEncode(buildSingboxConfig(socksPort)));
  try {
    _tunProcess = await Process.start('sing-box', ['run', '-c', file.path]);
    return null;
  } on ProcessException {
    try {
      _tunProcess = await Process.start('tun2socks', tun2socksArgs(socksPort));
      return null;
    } on ProcessException {
      return 'TUN mode needs sing-box or tun2socks, plus permission to create a tun device. Split mode is still available.';
    }
  }
}

Future<String?> setSystemProxy({required bool enabled, required int httpPort, required int socksPort}) async {
  try {
    if (Platform.isWindows) {
      final enable = enabled ? '1' : '0';
      final script = enabled
          ? 'Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name ProxyEnable -Type DWord -Value $enable; '
              'Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name ProxyServer -Value "127.0.0.1:$httpPort"; '
              'Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name ProxyOverride -Value "localhost;127.*;*.ir;<local>"'
          : 'Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name ProxyEnable -Type DWord -Value 0';
      final result = await Process.run('powershell', ['-NoProfile', '-Command', script]);
      if (result.exitCode != 0) return 'Windows proxy update failed.';
      return null;
    }
    if (Platform.isMacOS) {
      final listed = await Process.run('networksetup', ['-listallnetworkservices']);
      if (listed.exitCode != 0) return 'networksetup is not available.';
      final services = (listed.stdout as String).split('\n').skip(1);
      for (final raw in services) {
        final service = raw.trim().replaceFirst(RegExp(r'^\*'), '').trim();
        if (service.isEmpty) continue;
        if (enabled) {
          await Process.run('networksetup', ['-setwebproxy', service, '127.0.0.1', '$httpPort']);
          await Process.run('networksetup', ['-setsecurewebproxy', service, '127.0.0.1', '$httpPort']);
          await Process.run('networksetup', ['-setsocksfirewallproxy', service, '127.0.0.1', '$socksPort']);
          await Process.run('networksetup', ['-setproxybypassdomains', service, 'localhost', '127.0.0.1', '*.ir']);
        } else {
          await Process.run('networksetup', ['-setwebproxystate', service, 'off']);
          await Process.run('networksetup', ['-setsecurewebproxystate', service, 'off']);
          await Process.run('networksetup', ['-setsocksfirewallproxystate', service, 'off']);
        }
      }
      return null;
    }
    if (Platform.isLinux) {
      final mode = enabled ? 'manual' : 'none';
      final which = await Process.run('which', ['gsettings']);
      if (which.exitCode != 0) {
        return 'This desktop has no gsettings. Use split mode or the shell toggle.';
      }
      await Process.run('gsettings', ['set', 'org.gnome.system.proxy', 'mode', mode]);
      if (enabled) {
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.http', 'host', '127.0.0.1']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.http', 'port', '$httpPort']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.https', 'host', '127.0.0.1']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.https', 'port', '$httpPort']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.socks', 'host', '127.0.0.1']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy.socks', 'port', '$socksPort']);
        await Process.run('gsettings', ['set', 'org.gnome.system.proxy', 'ignore-hosts', "['localhost', '127.0.0.0/8', '*.ir']"]);
      }
      return null;
    }
  } on ProcessException {
    return 'Could not change the system proxy.';
  }
  return 'System proxy is not available on this platform.';
}

Future<ProbeMeasurement> measureThroughProxy({
  required int httpPort,
  required Uri target,
  bool download = false,
}) async {
  final client = HttpClient();
  client.findProxy = (_) => 'PROXY 127.0.0.1:$httpPort';
  client.connectionTimeout = const Duration(seconds: 20);
  final started = DateTime.now();
  try {
    final request = await client.getUrl(target);
    final response = await request.close().timeout(const Duration(seconds: 25));
    var bytes = 0;
    await for (final chunk in response) {
      bytes += chunk.length;
      if (!download && bytes > 0) break;
    }
    final elapsed = DateTime.now().difference(started).inMilliseconds;
    final seconds = elapsed <= 0 ? 0.001 : elapsed / 1000;
    return ProbeMeasurement(ok: response.statusCode < 500, latencyMs: elapsed, bytesPerSecond: download ? bytes / seconds : null);
  } finally {
    client.close(force: true);
  }
}

class ProbeMeasurement {
  ProbeMeasurement({required this.ok, required this.latencyMs, this.bytesPerSecond});
  final bool ok;
  final int latencyMs;
  final double? bytesPerSecond;
}
