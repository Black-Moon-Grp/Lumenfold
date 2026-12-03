# Lumenfold client

The Flutter app and the headless CLI live here and in `../cli`. Install and platform limits are in the repository README and in `../docs/PLATFORMS.md`.

```bash
flutter pub get
flutter analyze
flutter test
```

## Android core

The Android VPN runs Xray in-process through [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite) (`libv2ray.aar`, the binding v2rayNG uses), pinned to v26.11.9 to match the server's Xray pin. The AAR is not committed. Fetch it before an Android build:

```bash
bash android/fetch-libxray.sh   # downloads into android/app/libs and checks SHA-256
flutter build apk --release
```

`LumenfoldVpnService` opens the TUN (IPv4 and IPv6 default routes, DNS 1.1.1.1), excludes this app from the VPN so the core's relay connection cannot loop, and passes the descriptor to Xray's `tun` inbound (`CoreController.startLoop(config, fd)`). The relay-only config travels over the method channel in memory, is never written to disk, and Xray logging is off. Route-only sniffing with `AsIs` keeps name resolution off the device: DNS goes to the relay with everything else, while `.ir` names and Iranian/private IPs stay direct. On Android the app always runs as a full-device VPN; the Split/System/shell options are desktop-only. The client heartbeats every 30 s so the relay keeps the session lease.

The `android-release` workflow fetches the AAR, builds universal and per-ABI APKs, checks that `libgojni.so` is inside each one, and publishes them to the `android-latest` release (debug-signed).
