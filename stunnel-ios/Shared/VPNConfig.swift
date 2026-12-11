import Darwin
import Foundation
import Security

protocol VPNPrivateKeyStoring {
    func save(_ privateKey: String) throws
    func load() throws -> String?
    func delete() throws
}

struct KeychainPrivateKeyStore: VPNPrivateKeyStoring {
    private let service: String
    private let account: String

    init(
        service: String = "me.airtrack.stunnel.vpn",
        account: String = "client_private_key"
    ) {
        self.service = service
        self.account = account
    }

    func save(_ privateKey: String) throws {
        guard let data = privateKey.data(using: .utf8) else {
            throw VPNConfigError.runtimeJSONEncodingFailed
        }

        try delete()

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VPNConfigError.keychainError(status)
        }
    }

    func load() throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw VPNConfigError.keychainError(status)
        }

        return String(data: data, encoding: .utf8)
    }

    func delete() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VPNConfigError.keychainError(status)
        }
    }
}

private struct StoredVPNConfig: Codable {
    var mode: String
    var serverAddr: String
    var serverName: String
    var cert: String
}

private struct LegacyVPNConfig: Codable {
    var mode: String
    var serverAddr: String
    var serverName: String
    var cert: String
    var privKey: String?
}

struct VPNConfig: Codable {
    var mode: String
    var serverAddr: String
    var serverName: String
    var cert: String // Certificate content
    var privKey: String // Private key content
    
    static let sharedSuiteName = "group.me.airtrack.stunnel"
    static let configKey = "vpn_configuration"

    func parsedServerIP() throws -> String {
        let trimmed = serverAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        let host: String
        let portString: Substring

        if trimmed.hasPrefix("[") {
            guard let closingBracket = trimmed.firstIndex(of: "]") else {
                throw VPNConfigError.invalidServerAddress(serverAddr)
            }
            let afterBracket = trimmed.index(after: closingBracket)
            guard afterBracket < trimmed.endIndex, trimmed[afterBracket] == ":" else {
                throw VPNConfigError.invalidServerAddress(serverAddr)
            }
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closingBracket])
            portString = trimmed[trimmed.index(after: afterBracket)...]
            guard Self.isIPv6Address(host) else {
                throw VPNConfigError.invalidServerAddress(serverAddr)
            }
        } else {
            let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                throw VPNConfigError.invalidServerAddress(serverAddr)
            }
            host = String(parts[0])
            portString = parts[1]
            guard Self.isIPv4Address(host) else {
                throw VPNConfigError.invalidServerAddress(serverAddr)
            }
        }

        guard let port = UInt16(portString), port > 0 else {
            throw VPNConfigError.invalidServerAddress(serverAddr)
        }

        return host
    }

    static func isIPv4Address(_ address: String) -> Bool {
        var addr = in_addr()
        return address.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    static func isIPv6Address(_ address: String) -> Bool {
        var addr = in6_addr()
        return address.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    func save() throws {
        try save(
            defaults: UserDefaults(suiteName: VPNConfig.sharedSuiteName),
            privateKeyStore: KeychainPrivateKeyStore()
        )
    }

    func save(
        defaults: UserDefaults?,
        privateKeyStore: VPNPrivateKeyStoring = KeychainPrivateKeyStore()
    ) throws {
        guard let defaults else {
            throw VPNConfigError.sharedDefaultsUnavailable
        }

        try privateKeyStore.save(privKey)

        let stored = StoredVPNConfig(
            mode: mode,
            serverAddr: serverAddr,
            serverName: serverName,
            cert: cert
        )
        let encoder = JSONEncoder()
        let data = try encoder.encode(stored)
        defaults.set(data, forKey: VPNConfig.configKey)
    }

    static func load() throws -> VPNConfig? {
        try load(
            defaults: UserDefaults(suiteName: sharedSuiteName),
            privateKeyStore: KeychainPrivateKeyStore()
        )
    }

    static func load(
        defaults: UserDefaults?,
        privateKeyStore: VPNPrivateKeyStoring = KeychainPrivateKeyStore()
    ) throws -> VPNConfig? {
        guard let defaults else {
            throw VPNConfigError.sharedDefaultsUnavailable
        }

        guard let data = defaults.data(forKey: configKey) else {
            return nil
        }

        let decoder = JSONDecoder()
        let decoded = try decoder.decode(LegacyVPNConfig.self, from: data)

        let resolvedKey: String
        if let legacyKey = decoded.privKey, !legacyKey.isEmpty {
            // Migrate legacy plaintext private key out of UserDefaults into Keychain.
            try privateKeyStore.save(legacyKey)
            let migrated = StoredVPNConfig(
                mode: decoded.mode,
                serverAddr: decoded.serverAddr,
                serverName: decoded.serverName,
                cert: decoded.cert
            )
            let strippedData = try JSONEncoder().encode(migrated)
            defaults.set(strippedData, forKey: configKey)
            resolvedKey = legacyKey
        } else {
            resolvedKey = try privateKeyStore.load() ?? ""
        }

        return VPNConfig(
            mode: decoded.mode,
            serverAddr: decoded.serverAddr,
            serverName: decoded.serverName,
            cert: decoded.cert,
            privKey: resolvedKey
        )
    }

    func makeRuntimeConfigJSON() throws -> String {
        try StunnelRuntimeConfigWriter().write(config: self)
    }

    func makeRuntimeConfigJSON(containerURL: URL?) throws -> String {
        try StunnelRuntimeConfigWriter(containerURL: containerURL).write(config: self)
    }
}

enum VPNConfigError: LocalizedError {
    case sharedDefaultsUnavailable
    case sharedContainerUnavailable
    case certWriteFailed(Error)
    case keyWriteFailed(Error)
    case runtimeJSONEncodingFailed
    case invalidServerAddress(String)
    case keychainError(OSStatus)

    var errorDescription: String? {
        switch self {
        case .sharedDefaultsUnavailable:
            return "Shared App Group defaults are unavailable"
        case .sharedContainerUnavailable:
            return "Shared App Group container is unavailable"
        case .certWriteFailed(let error):
            return "Failed to write client certificate: \(error.localizedDescription)"
        case .keyWriteFailed(let error):
            return "Failed to write client key: \(error.localizedDescription)"
        case .runtimeJSONEncodingFailed:
            return "Failed to encode runtime stunnel configuration"
        case .invalidServerAddress(let address):
            return "Invalid server address '\(address)': expected IP:Port"
        case .keychainError(let status):
            return "Keychain operation failed with status \(status)"
        }
    }
}

struct StunnelRuntimeConfigWriter {
    private static let certFileName = "client.crt"
    private static let keyFileName = "client.key"
    private let containerURL: URL?

    init(containerURL: URL? = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: VPNConfig.sharedSuiteName
    )) {
        self.containerURL = containerURL
    }

    func write(config: VPNConfig) throws -> String {
        let certPath = try writeFile(
            name: Self.certFileName,
            content: config.cert,
            restrictedPermissions: false,
            mapError: VPNConfigError.certWriteFailed
        )
        let keyPath = try writeFile(
            name: Self.keyFileName,
            content: config.privKey,
            restrictedPermissions: true,
            mapError: VPNConfigError.keyWriteFailed
        )

        let rustConfig: [String: String] = [
            "mode": config.mode,
            "server_addr": config.serverAddr,
            "server_name": config.serverName,
            "cert": certPath,
            "priv_key": keyPath,
        ]

        guard let data = try? JSONSerialization.data(withJSONObject: rustConfig, options: []),
              let jsonString = String(data: data, encoding: .utf8) else {
            throw VPNConfigError.runtimeJSONEncodingFailed
        }

        return jsonString
    }

    func cleanup() {
        guard let containerURL else {
            return
        }

        for name in [Self.certFileName, Self.keyFileName] {
            let fileURL = containerURL.appendingPathComponent(name)
            try? FileManager.default.removeItem(at: fileURL)
        }
    }

    private func writeFile(
        name: String,
        content: String,
        restrictedPermissions: Bool,
        mapError: (Error) -> VPNConfigError
    ) throws -> String {
        guard let containerURL else {
            throw VPNConfigError.sharedContainerUnavailable
        }

        let fileURL = containerURL.appendingPathComponent(name)
        do {
            guard let data = content.data(using: .utf8) else {
                throw VPNConfigError.runtimeJSONEncodingFailed
            }
            try data.write(
                to: fileURL,
                options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
            )
            if restrictedPermissions {
                try FileManager.default.setAttributes(
                    [.posixPermissions: 0o600],
                    ofItemAtPath: fileURL.path
                )
            }
        } catch {
            throw mapError(error)
        }

        return fileURL.path
    }
}
