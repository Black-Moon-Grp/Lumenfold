import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

const secureChannel = MethodChannel('lumenfold/secure_store');

class Profile {
  Profile({required this.server, required this.token});
  final String server;
  final String token;

  Map<String, dynamic> toJson() => {'server': server, 'token': token};
}

class TokenVault {
  Future<File> _file() async {
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        Directory.systemTemp.path;
    final dir = Directory('$home/.config/lumenfold');
    await dir.create(recursive: true);
    return File('${dir.path}/profile.json');
  }

  Future<void> write(Profile profile) async {
    final payload = jsonEncode(profile.toJson());
    if (Platform.isAndroid || Platform.isIOS) {
      await secureChannel.invokeMethod<void>('write', {'payload': payload});
      return;
    }
    final file = await _file();
    await file.writeAsString(payload);
    if (!Platform.isWindows) {
      await Process.run('chmod', ['600', file.path]);
    }
  }

  Future<Profile?> read() async {
    String? payload;
    if (Platform.isAndroid || Platform.isIOS) {
      payload = await secureChannel.invokeMethod<String>('read');
    } else {
      final file = await _file();
      if (!file.existsSync()) return null;
      payload = await file.readAsString();
    }
    if (payload == null || payload.isEmpty) return null;
    final data = jsonDecode(payload);
    if (data is! Map) return null;
    final server = data['server'];
    final token = data['token'];
    if (server is! String || token is! String || server.isEmpty || token.isEmpty) {
      return null;
    }
    return Profile(server: server, token: token);
  }

  Future<void> clear() async {
    if (Platform.isAndroid || Platform.isIOS) {
      await secureChannel.invokeMethod<void>('clear');
      return;
    }
    final file = await _file();
    if (file.existsSync()) await file.delete();
  }
}
