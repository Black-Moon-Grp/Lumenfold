# Platforms

The tree is https://github.com/Black-Moon-Grp/Lumenfold. Client installers are under `deploy/` on that repository (`main`).

## Desktop: Linux, Windows, macOS

The supported integration is a bundled or installed `xray` binary started as a subprocess. The Flutter app and the Python CLI both write a relay-only config and exec `xray run -c`. Set `XRAY_BIN` if the binary is not on `PATH`. Set `XRAY_LOCATION_ASSET` to the directory that contains `geoip.dat` and `geosite.dat`; without those files Xray will refuse the `geoip:ir` and `geosite:category-ir` rules. The installers download both the binary (checksum required) and the geo files (checksum used when the publisher provides one).

Split mode needs nothing but the local ports. System-proxy mode uses:

- Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
- macOS: `networksetup` per network service
- Linux: `gsettings` for `org.gnome.system.proxy` when it exists

KDE, or a Linux desktop without `gsettings`, should use split mode or the shell toggle. The CLI’s `--mode system` does not click those OS switches; it prints that the ports are open. The Flutter client performs the OS change.

Desktop TUN mode is available when `sing-box` or `tun2socks` is on `PATH`. The Flutter “TUN” choice and `lumenfold connect --mode tun` start one of those in front of the local Xray SOCKS port and kill that helper on disconnect. sing-box is preferred. Its config sets `strict_route`, hijacks port 53 (`hijack-dns`), and sends those queries to 1.1.1.1 through the local Xray SOCKS port. Private addresses and `.ir` names stay direct. Everything else is handed to Xray, which still applies `geoip:ir` and `geosite:category-ir`. tun2socks does not hijack DNS itself; it only sends tun packets to `socks5://127.0.0.1:<socks port>`, with the port filled in.

This needs permission to create a tun device (root or `CAP_NET_ADMIN` on Linux). Neither binary is bundled. If both are missing, the local SOCKS and HTTP ports stay up and the UI says so.

DNS that still leaks with this setup:

- DNS over HTTPS or DNS over TLS does not use port 53, so the hijack does not see it.
- A resolver on a private or LAN address is routed direct, and a query sent there leaves the tunnel.
- tun2socks does not install the sing-box DNS hijack. Use sing-box when the leak that matters is plaintext DNS.

Android and iOS do not use this desktop helper.

Build the GUI when Flutter is installed:

```bash
cd client
flutter pub get
flutter build linux    # or windows, or macos
```

macOS and Windows release builds need the platform’s normal code signing if you ship them to other people. A local debug run does not.

## Android

`VpnService` is the realistic way to carry all device traffic. The project includes:

- `LumenfoldVpnService`, which builds a TUN interface (`10.7.0.2/32`, default route) and a foreground notification
- `XrayRuntime`, which drives AndroidLibXrayLite (`libv2ray.aar`, v26.11.9) directly: `Libv2ray.initCoreEnv`, `CoreController.startLoop(config, tunFd)` and `stopLoop`
- `TokenStore`, which encrypts the relay token with a key that stays in the Android Keystore
- A method channel `lumenfold/tun` (`prepare`, `start`, `stop`) and `lumenfold/secure_store`

`android/app/libs/*.aar` is on the Gradle file tree. `client/android/fetch-libxray.sh` downloads the pinned AndroidLibXrayLite AAR there and checks its SHA-256; the `android-release` workflow runs it before every build. If the core fails to start, the service closes the TUN and stops instead of leaving a black-hole VPN up.

Cleartext HTTP to the relay API is allowed (`usesCleartextTraffic`) so a private `http://` panel works. Prefer HTTPS for any relay that is not on a trusted LAN.

Release builds in this tree use the debug signing config so `flutter run --release` works on a device you own. Play Store installs need your own upload key. `minSdk` follows the Flutter template. `VpnService` and the Keystore GCM path are available on the API levels Flutter currently targets; if you lower `minSdk` below 23, re-check the Keystore call.

Memory: a gomobile Xray inside a VPN process is typically well under the limits that constrain iOS, but a foreground service is required from Android 8 upward and a special-use foreground-service type is declared for newer releases.

## iOS

A device-wide tunnel has to be a Packet Tunnel Provider (`NEPacketTunnelProvider`) inside a Network Extension. App Store rules also require a paid Apple Developer account, the Network Extensions capability, and a provisioning profile that includes `packet-tunnel-provider`. The extension has a hard memory limit (on current iOS this is on the order of 50 MB; older releases were 15 MB). A full Xray build has to be a slim xcframework or it will be jetsam-killed. That is why many iOS clients use a purpose-built libXray rather than the desktop binary.

This repository contains, and does not pretend to have installed:

- `client/ios/PacketTunnel/PacketTunnelProvider.swift` — sets tunnel settings, then returns `coreNotLinked` until an xcframework is linked
- `client/ios/PacketTunnel/Info.plist` — `com.apple.networkextension.packet-tunnel`
- `client/ios/PacketTunnel/PacketTunnel.entitlements` — the extension entitlement and an app group `group.app.lumenfold`
- An app-target method channel that answers `NE_EXTENSION_NOT_LINKED` so the UI can explain the gap
- Keychain storage for the relay token in `AppDelegate.swift`

To finish it on a Mac with a developer account:

1. Open `client/ios/Runner.xcworkspace` in Xcode.
2. Add a Packet Tunnel Extension target. Use the bundle id `app.lumenfold.lumenfold.PacketTunnel`.
3. Replace the generated provider with `PacketTunnelProvider.swift` and the plist and entitlements in `client/ios/PacketTunnel/`.
4. Add the Network Extensions capability to both the app and the extension. Add the App Group `group.app.lumenfold` to both.
5. Link your libXray xcframework into the extension and replace the `coreNotLinked` branch with the library’s start function, reading a relay-only JSON from the app group. Do not put upstream URIs in that file.
6. Archive with your team’s signing. A free personal team cannot ship a packet tunnel.

Until that target exists, iOS can still use the relay the way a browser would: run the desktop or CLI client and point the phone at its local HTTP proxy. That is split tunneling by another machine, not a Network Extension, and Lumenfold does not automate it.

## What still needs your credentials

- Apple Developer Program membership, a provisioning profile, and an libXray xcframework for the iOS tunnel.
- An Android release keystore before Play distribution. The published APKs are debug-signed.
- A domain and an email if you want the installer to request a publicly trusted certificate with certbot (`--domain` and `--email`). Without them the installer writes a self-signed relay certificate. Clients pin a self-signed relay certificate (`pinnedPeerCertSha256` in Xray 26.11.9) and do not set `allowInsecure`.
