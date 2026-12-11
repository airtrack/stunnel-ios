import XCTest
@testable import stunnel_ios

final class VPNConfigTests: XCTestCase {
    private let suiteName = "group.me.airtrack.stunnel.tests"

    override func tearDownWithError() throws {
        UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
        try? FileManager.default.removeItem(at: makeTempDirectory())
    }

    func testSaveAndLoadRoundTripsConfigurationWithoutPersistingKeyInDefaults() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        let keyStore = FakePrivateKeyStore()
        let config = sampleConfig()

        try config.save(defaults: defaults, privateKeyStore: keyStore)

        let rawData = try XCTUnwrap(defaults.data(forKey: VPNConfig.configKey))
        let rawJSON = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: rawData) as? [String: Any]
        )
        XCTAssertNil(rawJSON["privKey"])
        XCTAssertEqual(keyStore.storedKey, config.privKey)

        let loaded = try XCTUnwrap(VPNConfig.load(defaults: defaults, privateKeyStore: keyStore))
        XCTAssertEqual(loaded.mode, config.mode)
        XCTAssertEqual(loaded.serverAddr, config.serverAddr)
        XCTAssertEqual(loaded.serverName, config.serverName)
        XCTAssertEqual(loaded.cert, config.cert)
        XCTAssertEqual(loaded.privKey, config.privKey)
    }

    func testLoadMigratesLegacyPrivateKeyFromDefaultsToKeychain() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        let keyStore = FakePrivateKeyStore()
        let legacyConfig = sampleConfig()
        defaults.set(try JSONEncoder().encode(legacyConfig), forKey: VPNConfig.configKey)

        let loaded = try XCTUnwrap(VPNConfig.load(defaults: defaults, privateKeyStore: keyStore))

        XCTAssertEqual(loaded.privKey, legacyConfig.privKey)
        XCTAssertEqual(keyStore.storedKey, legacyConfig.privKey)

        let scrubbedData = try XCTUnwrap(defaults.data(forKey: VPNConfig.configKey))
        let scrubbedJSON = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: scrubbedData) as? [String: Any]
        )
        XCTAssertNil(scrubbedJSON["privKey"])
    }

    func testRuntimeConfigWritesCertificateFilesWithRestrictedKeyPermissionsAndCleansUp() throws {
        let config = sampleConfig()
        let directory = makeTempDirectory()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        let writer = StunnelRuntimeConfigWriter(containerURL: directory)
        let json = try writer.write(config: config)
        let payload = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: String]
        )

        let certPath = try XCTUnwrap(payload["cert"])
        let keyPath = try XCTUnwrap(payload["priv_key"])

        XCTAssertEqual(try String(contentsOfFile: certPath, encoding: .utf8), config.cert)
        XCTAssertEqual(try String(contentsOfFile: keyPath, encoding: .utf8), config.privKey)
        XCTAssertEqual(payload["mode"], config.mode)
        XCTAssertEqual(payload["server_addr"], config.serverAddr)
        XCTAssertEqual(payload["server_name"], config.serverName)

        let attributes = try FileManager.default.attributesOfItem(atPath: keyPath)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(permissions, 0o600)

        writer.cleanup()
        XCTAssertFalse(FileManager.default.fileExists(atPath: certPath))
        XCTAssertFalse(FileManager.default.fileExists(atPath: keyPath))
    }

    func testRuntimeConfigFailsWithoutContainerDirectory() {
        let config = sampleConfig()

        XCTAssertThrowsError(try config.makeRuntimeConfigJSON(containerURL: nil)) { error in
            guard case VPNConfigError.sharedContainerUnavailable = error else {
                return XCTFail("Expected sharedContainerUnavailable, got \(error)")
            }
        }
    }

    func testParsedServerIPExtractsIPv4AndIPv6WithoutPort() throws {
        var config = sampleConfig()
        config.serverAddr = "203.0.113.10:443"
        XCTAssertEqual(try config.parsedServerIP(), "203.0.113.10")

        config.serverAddr = "[2001:db8::1]:8443"
        XCTAssertEqual(try config.parsedServerIP(), "2001:db8::1")
    }

    func testParsedServerIPRejectsMissingPortOrNonIPHost() {
        for invalid in ["203.0.113.10", "example.com:443", "203.0.113.10:0", "203.0.113.10:99999", ""] {
            var config = sampleConfig()
            config.serverAddr = invalid

            XCTAssertThrowsError(try config.parsedServerIP(), "Expected failure for \(invalid)") { error in
                guard case VPNConfigError.invalidServerAddress = error else {
                    return XCTFail("Expected invalidServerAddress for \(invalid), got \(error)")
                }
            }
        }
    }

    private func sampleConfig() -> VPNConfig {
        VPNConfig(
            mode: "s2n-quic",
            serverAddr: "127.0.0.1:443",
            serverName: "localhost",
            cert: "CERT",
            privKey: "KEY"
        )
    }

    private func makeTempDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(
            "stunnel-ios-tests",
            isDirectory: true
        )
    }
}

private final class FakePrivateKeyStore: VPNPrivateKeyStoring {
    var storedKey: String?

    func save(_ privateKey: String) throws {
        storedKey = privateKey
    }

    func load() throws -> String? {
        storedKey
    }

    func delete() throws {
        storedKey = nil
    }
}
