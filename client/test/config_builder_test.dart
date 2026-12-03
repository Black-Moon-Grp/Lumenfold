import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:lumenfold/config_builder.dart';

void main() {
  test('client config carries the relay only and the Iran bypass rules', () {
    final config = buildClientConfig(
      relayHost: 'relay.example',
      relayPort: 4430,
      password: 'abc123session',
    );
    final text = jsonEncode(config);
    expect(text.contains('198.51.100.23'), isFalse);
    expect(text.contains('vless://'), isFalse);
    expect(text.contains('geoip:ir'), isTrue);
    expect(text.contains('geosite:category-ir'), isTrue);
    expect(text.contains('domain:.ir'), isTrue);
    final servers = config['outbounds'][0]['settings']['servers'] as List;
    expect(servers.first['address'], 'relay.example');
    expect(servers.first['password'], 'abc123session');
    expect(jsonEncode(config).contains('allowInsecure'), isFalse);
  });

  test('relay tls pins the certificate and does not skip verification', () {
    final config = buildClientConfig(
      relayHost: 'relay.example',
      relayPort: 443,
      password: 'abc',
      tls: true,
      pinSha256: ['ab' * 32],
    );
    final text = jsonEncode(config);
    final tls = config['outbounds'][0]['streamSettings']['tlsSettings'] as Map;
    expect(text.contains('allowInsecure'), isFalse);
    expect(tls['pinnedPeerCertSha256'], 'ab' * 32);
  });

  test('sing-box hijacks port 53 and the tun2socks port is interpolated', () {
    final config = buildSingboxConfig(10821);
    final text = jsonEncode(config);
    expect(config['inbounds'][0]['strict_route'], isTrue);
    expect(text.contains('hijack-dns'), isTrue);
    expect(config['outbounds'][0]['server_port'], 10821);
    final args = tun2socksArgs(10821);
    expect(args.join(' '), contains('socks5://127.0.0.1:10821'));
    expect(args.join(' '), isNot(contains(r'$socksPort')));
  });

  test('exit sanitizer drops unexpected fields', () {
    final clean = sanitizeExit({
      'id': 3,
      'alias': 'Frankfurt',
      'location': 'Unlisted',
      'status': 'active',
      'latency_ms': 12,
      'address': '198.51.100.23',
      'password': 'secret',
    });
    expect(clean.keys, ['id', 'alias', 'location', 'status', 'latency_ms']);
    expect(jsonEncode(clean).contains('198.51.100.23'), isFalse);
  });

  test('android tun config adds the fd inbound and never resolves locally', () {
    final config = buildAndroidTunConfig(
      relayHost: 'relay.example',
      relayPort: 4430,
      password: 'abc123session',
    );
    final text = jsonEncode(config);
    final inbounds = config['inbounds'] as List;
    expect(inbounds.first['protocol'], 'tun');
    expect(inbounds.first['sniffing']['routeOnly'], isTrue);
    expect(config['routing']['domainStrategy'], 'AsIs');
    expect(config['log']['loglevel'], 'none');
    expect(text.contains('vless://'), isFalse);
    expect(text.contains('allowInsecure'), isFalse);
    expect(text.contains('geoip:ir'), isTrue);
    final servers = config['outbounds'][0]['settings']['servers'] as List;
    expect(servers.single['address'], 'relay.example');
  });
}
