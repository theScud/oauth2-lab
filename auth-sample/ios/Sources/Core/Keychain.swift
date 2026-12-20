import Foundation
import Security

/// The refresh token is the user's whole session: it can mint access tokens for
/// every service. So it goes in the Keychain (encrypted by the Secure Enclave,
/// never in backups thanks to ThisDeviceOnly), never in UserDefaults or a file.
struct Keychain {
    let service: String

    func set(_ value: String, for key: String) {
        delete(key)
        let item: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecValueData: Data(value.utf8),
            // Readable once the phone has been unlocked after boot (so background
            // refreshes work), and not restored onto another device from a backup.
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(item as CFDictionary, nil)
        assert(status == errSecSuccess, "Keychain write failed: \(status)")
    }

    func get(_ key: String) -> String? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: key,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    func delete(_ key: String) {
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: key]
        SecItemDelete(query as CFDictionary)
    }
}
