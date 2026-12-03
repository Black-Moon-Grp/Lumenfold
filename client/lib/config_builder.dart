/// Local Xray config. It contains only the relay the person typed and a
/// relay-issued session password. Upstream addresses are not arguments.
Map<String, dynamic> buildClientConfig({
  required String relayHost,
  required int relayPort,
  required String password,
  int socksPort = 10821,
  int httpPort = 10822,
  bool tls = false,
  bool geoAssets = true,
  List<String> pinSha256 = const [],
}) {
  final ipRules = <String>['geoip:private'];
  final domainRules = <String>['domain:.ir'];
  if (geoAssets) {
    ipRules.add('geoip:ir');
    domainRules.insert(0, 'geosite:category-ir');
  }
  final stream = <String, dynamic>{
    'network': 'tcp',
    'security': tls ? 'tls' : 'none',
  };
  if (tls) {
    final tlsSettings = <String, dynamic>{'serverName': relayHost};
    if (pinSha256.isNotEmpty) {
      tlsSettings['pinnedPeerCertSha256'] = pinSha256.join(',');
    }
    stream['tlsSettings'] = tlsSettings;
  }
  return {
    'log': {'loglevel': 'warning', 'access': 'none'},
    'inbounds': [
      {
        'tag': 'socks-in',
        'listen': '127.0.0.1',
        'port': socksPort,
        'protocol': 'socks',
        'settings': {'udp': true},
        'sniffing': {
          'enabled': true,
          'destOverride': ['http', 'tls'],
        },
      },
      {
        'tag': 'http-in',
        'listen': '127.0.0.1',
        'port': httpPort,
        'protocol': 'http',
        'sniffing': {
          'enabled': true,
          'destOverride': ['http', 'tls'],
        },
      },
    ],
    'outbounds': [
      {
        'tag': 'relay',
        'protocol': 'trojan',
        'settings': {
          'servers': [
            {'address': relayHost, 'port': relayPort, 'password': password},
          ],
        },
        'streamSettings': stream,
      },
      {'tag': 'direct', 'protocol': 'freedom', 'settings': <String, dynamic>{}},
      {'tag': 'block', 'protocol': 'blackhole', 'settings': <String, dynamic>{}},
    ],
    'routing': {
      'domainStrategy': 'IPIfNonMatch',
      'rules': [
        {'type': 'field', 'ip': ipRules, 'outboundTag': 'direct'},
        {'type': 'field', 'domain': domainRules, 'outboundTag': 'direct'},
        {'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'relay'},
      ],
    },
  };
}

/// Desktop TUN config. Port 53 is hijacked; other traffic uses the local Xray port.
Map<String, dynamic> buildSingboxConfig(int socksPort) {
  return {
    'log': {'level': 'warn'},
    'inbounds': [
      {
        'type': 'tun',
        'tag': 'tun-in',
        'address': ['172.19.0.1/30'],
        'auto_route': true,
        'strict_route': true,
      },
    ],
    'outbounds': [
      {'type': 'socks', 'tag': 'xray', 'server': '127.0.0.1', 'server_port': socksPort},
      {'type': 'direct', 'tag': 'direct'},
    ],
    'dns': {
      'servers': [
        {'tag': 'remote', 'address': '1.1.1.1', 'detour': 'xray'},
        {'tag': 'direct-dns', 'address': '1.1.1.1', 'detour': 'direct'},
      ],
      'rules': [
        {'domain_suffix': ['.ir'], 'server': 'direct-dns'},
      ],
      'final': 'remote',
    },
    'route': {
      'rules': [
        {'port': 53, 'action': 'hijack-dns'},
        {'ip_is_private': true, 'outbound': 'direct'},
        {'domain_suffix': ['.ir', 'ir'], 'outbound': 'direct'},
      ],
      'final': 'xray',
    },
  };
}

/// tun2socks has no DNS hijack. The port must be the number, not the characters `$socksPort`.
List<String> tun2socksArgs(int socksPort) {
  return ['-device', 'tun://lumenfold', '-proxy', 'socks5://127.0.0.1:$socksPort'];
}

/// Keeps only the fields the relay is allowed to show.
Map<String, dynamic> sanitizeExit(Map<String, dynamic> raw) {
  return {
    'id': raw['id'],
    'alias': raw['alias'],
    'location': raw['location'],
    'status': raw['status'],
    'latency_ms': raw['latency_ms'],
  };
}

/// Android in-process core. The same relay-only client config plus a TUN
/// inbound that reads the VpnService descriptor (`xray.tun.fd`).
///
/// Sniffing is route-only and the domain strategy is `AsIs`, so the core
/// never resolves names locally: DNS packets from the TUN go to the relay
/// like any other traffic, and `.ir` names are matched from the sniffed
/// domain. Logging is off so nothing about the relay reaches logcat.
Map<String, dynamic> buildAndroidTunConfig({
  required String relayHost,
  required int relayPort,
  required String password,
  int socksPort = 10821,
  int httpPort = 10822,
  bool tls = false,
  List<String> pinSha256 = const [],
  int mtu = 1500,
}) {
  final config = buildClientConfig(
    relayHost: relayHost,
    relayPort: relayPort,
    password: password,
    socksPort: socksPort,
    httpPort: httpPort,
    tls: tls,
    pinSha256: pinSha256,
  );
  config['log'] = {'loglevel': 'none', 'access': 'none', 'error': 'none'};
  final inbounds = config['inbounds'] as List;
  inbounds.insert(0, {
    'tag': 'tun-in',
    'protocol': 'tun',
    'settings': {'name': 'xray0', 'mtu': mtu},
    'sniffing': {
      'enabled': true,
      'destOverride': ['http', 'tls', 'quic'],
      'routeOnly': true,
    },
  });
  (config['routing'] as Map<String, dynamic>)['domainStrategy'] = 'AsIs';
  return config;
}
