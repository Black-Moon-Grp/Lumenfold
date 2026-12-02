import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let messenger = engineBridge.applicationRegistrar.messenger()
    let secure = FlutterMethodChannel(name: "lumenfold/secure_store", binaryMessenger: messenger)
    secure.setMethodCallHandler { call, result in
      switch call.method {
      case "write":
        let args = call.arguments as? [String: Any]
        let payload = args?["payload"] as? String ?? ""
        if KeychainStore.write(payload) {
          result(nil)
        } else {
          result(FlutterError(code: "keychain", message: "Could not store the token", details: nil))
        }
      case "read":
        result(KeychainStore.read())
      case "clear":
        KeychainStore.clear()
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    let tun = FlutterMethodChannel(name: "lumenfold/tun", binaryMessenger: messenger)
    tun.setMethodCallHandler { call, result in
      switch call.method {
      case "prepare":
        result(false)
      case "start":
        result(["ok": false, "error": "NE_EXTENSION_NOT_LINKED"])
      case "stop":
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}

enum KeychainStore {
  static let service = "app.lumenfold.token"
  static let account = "relay-token"

  static func write(_ payload: String) -> Bool {
    let data = Data(payload.utf8)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)
    var insert = query
    insert[kSecValueData as String] = data
    insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    return SecItemAdd(insert as CFDictionary, nil) == errSecSuccess
  }

  static func read() -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else { return nil }
    return String(data: data, encoding: .utf8)
  }

  static func clear() {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)
  }
}
