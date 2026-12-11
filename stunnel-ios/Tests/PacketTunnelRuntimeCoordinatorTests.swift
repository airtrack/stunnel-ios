import XCTest

final class PacketTunnelRuntimeCoordinatorTests: XCTestCase {
    func testMakeRuntimeLoadsConfigAndStartsCore() throws {
        let loader = FakeVPNConfigLoader(config: sampleConfig())
        let core = FakePacketTunnelCoreManager(createHandle: UnsafeMutableRawPointer(bitPattern: 0x1))
        let coordinator = PacketTunnelRuntimeCoordinator(
            configLoader: loader,
            coreManager: core,
            runtimeConfigBuilder: { _ in "{\"mode\":\"s2n-quic\"}" }
        )

        let runtime = try coordinator.makeRuntime(packetContext: nil, callback: testPacketCallback)

        XCTAssertEqual(runtime.config.mode, "s2n-quic")
        XCTAssertEqual(core.startCalls, 1)
        XCTAssertEqual(core.callbackRegistrations, 1)
        XCTAssertFalse(core.didClearCallback)
        XCTAssertFalse(core.didStop)
    }

    func testMakeRuntimeStopsCoreWhenStartFails() {
        let loader = FakeVPNConfigLoader(config: sampleConfig())
        let core = FakePacketTunnelCoreManager(
            createHandle: UnsafeMutableRawPointer(bitPattern: 0x2),
            startResult: false
        )
        let coordinator = PacketTunnelRuntimeCoordinator(
            configLoader: loader,
            coreManager: core,
            runtimeConfigBuilder: { _ in "{\"mode\":\"s2n-quic\"}" }
        )

        XCTAssertThrowsError(try coordinator.makeRuntime(packetContext: nil, callback: testPacketCallback)) { error in
            guard case PacketTunnelRuntimeError.coreStartFailed = error else {
                return XCTFail("Expected coreStartFailed, got \(error)")
            }
        }

        XCTAssertTrue(core.didClearCallback)
        XCTAssertTrue(core.didStop)
    }

    func testMakeRuntimeFailsWhenConfigIsMissing() {
        let loader = FakeVPNConfigLoader(config: nil)
        let core = FakePacketTunnelCoreManager(createHandle: UnsafeMutableRawPointer(bitPattern: 0x3))
        let coordinator = PacketTunnelRuntimeCoordinator(
            configLoader: loader,
            coreManager: core,
            runtimeConfigBuilder: { _ in "{\"mode\":\"s2n-quic\"}" }
        )

        XCTAssertThrowsError(try coordinator.makeRuntime(packetContext: nil, callback: testPacketCallback)) { error in
            guard case PacketTunnelRuntimeError.missingConfig = error else {
                return XCTFail("Expected missingConfig, got \(error)")
            }
        }

        XCTAssertEqual(core.startCalls, 0)
    }

    func testTunnelNetworkSettingsStripsPortAndExcludesServerAndPrivateRoutes() throws {
        var config = sampleConfig()
        config.serverAddr = "203.0.113.10:443"

        let settings = try TunnelNetworkSettingsBuilder.makeSettings(for: config)

        XCTAssertEqual(settings.tunnelRemoteAddress, "203.0.113.10")
        XCTAssertEqual(settings.ipv4Settings?.addresses, ["198.18.0.2"])
        XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.255.255.0"])

        let excluded = settings.ipv4Settings?.excludedRoutes ?? []
        let pairs = excluded.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        XCTAssertTrue(pairs.contains("203.0.113.10/255.255.255.255"))
        XCTAssertTrue(pairs.contains("10.0.0.0/255.0.0.0"))
        XCTAssertTrue(pairs.contains("127.0.0.0/255.0.0.0"))
        XCTAssertTrue(pairs.contains("169.254.0.0/255.255.0.0"))
        XCTAssertTrue(pairs.contains("172.16.0.0/255.240.0.0"))
        XCTAssertTrue(pairs.contains("192.168.0.0/255.255.0.0"))

        XCTAssertEqual(settings.ipv6Settings?.addresses, ["fd00:198:18::2"])
        XCTAssertEqual(settings.ipv6Settings?.networkPrefixLengths, [64])
        let excludedV6 = (settings.ipv6Settings?.excludedRoutes ?? []).map {
            "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)"
        }
        XCTAssertTrue(excludedV6.contains("::1/128"))
        XCTAssertTrue(excludedV6.contains("fc00::/7"))
        XCTAssertTrue(excludedV6.contains("fe80::/10"))
    }

    func testTunnelNetworkSettingsExcludesIPv6ServerRoute() throws {
        var config = sampleConfig()
        config.serverAddr = "[2001:db8::1]:443"

        let settings = try TunnelNetworkSettingsBuilder.makeSettings(for: config)

        XCTAssertEqual(settings.tunnelRemoteAddress, "2001:db8::1")
        let excludedV6 = (settings.ipv6Settings?.excludedRoutes ?? []).map {
            "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)"
        }
        XCTAssertTrue(excludedV6.contains("2001:db8::1/128"))
    }

    func testStopRuntimeCleansUpTemporaryKeyFiles() throws {
        let loader = FakeVPNConfigLoader(config: sampleConfig())
        let core = FakePacketTunnelCoreManager(createHandle: UnsafeMutableRawPointer(bitPattern: 0x5))
        var cleanCount = 0
        let coordinator = PacketTunnelRuntimeCoordinator(
            configLoader: loader,
            coreManager: core,
            runtimeConfigBuilder: { _ in "{\"mode\":\"s2n-quic\"}" },
            runtimeFileCleaner: { cleanCount += 1 }
        )

        let runtime = try coordinator.makeRuntime(packetContext: nil, callback: testPacketCallback)
        XCTAssertEqual(cleanCount, 0)

        coordinator.stopRuntime(handle: runtime.handle)
        XCTAssertEqual(cleanCount, 1)
    }

    func testSessionStopPreventsConcurrentUseAfterFree() throws {
        let loader = FakeVPNConfigLoader(config: sampleConfig())
        let core = FakePacketTunnelCoreManager(createHandle: UnsafeMutableRawPointer(bitPattern: 0x4))
        let coordinator = PacketTunnelRuntimeCoordinator(
            configLoader: loader,
            coreManager: core,
            runtimeConfigBuilder: { _ in "{\"mode\":\"s2n-quic\"}" }
        )
        let session = PacketTunnelSession(coordinator: coordinator, coreManager: core)
        var releaseCount = 0

        _ = try session.start(
            packetContext: nil,
            callback: testPacketCallback,
            releaseContext: { releaseCount += 1 }
        )

        let packet = Data([0x45, 0x00, 0x00, 0x14])
        XCTAssertTrue(session.processPacket(packet))

        let group = DispatchGroup()
        let queue = DispatchQueue(label: "test.session.concurrency", attributes: .concurrent)

        for index in 0..<200 {
            group.enter()
            queue.async {
                if index == 50 {
                    session.stop()
                } else {
                    _ = session.processPacket(packet)
                }
                group.leave()
            }
        }
        group.wait()

        session.stop()
        XCTAssertFalse(session.processPacket(packet))
        XCTAssertFalse(core.usedHandleAfterStop)
        XCTAssertEqual(releaseCount, 1)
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
}

private struct FakeVPNConfigLoader: VPNConfigLoading {
    let config: VPNConfig?

    func load() throws -> VPNConfig? {
        config
    }
}

private final class FakePacketTunnelCoreManager: PacketTunnelCoreManaging {
    private let stateLock = NSLock()
    let createHandle: UnsafeMutableRawPointer?
    let startResult: Bool
    var startCalls = 0
    var callbackRegistrations = 0
    var processPacketCalls = 0
    var didClearCallback = false
    var didStop = false
    var usedHandleAfterStop = false

    init(createHandle: UnsafeMutableRawPointer?, startResult: Bool = true) {
        self.createHandle = createHandle
        self.startResult = startResult
    }

    func create(configJson: String) -> UnsafeMutableRawPointer? {
        createHandle
    }

    func setPacketCallback(
        handle: UnsafeMutableRawPointer,
        context: UnsafeMutableRawPointer?,
        callback: StunnelPacketCallback
    ) {
        stateLock.lock()
        callbackRegistrations += 1
        stateLock.unlock()
    }

    func start(handle: UnsafeMutableRawPointer) -> Bool {
        stateLock.lock()
        startCalls += 1
        stateLock.unlock()
        return startResult
    }

    func processPacket(
        handle: UnsafeMutableRawPointer,
        packet: UnsafePointer<UInt8>,
        length: Int
    ) {
        stateLock.lock()
        if didStop {
            usedHandleAfterStop = true
        }
        processPacketCalls += 1
        stateLock.unlock()
    }

    func clearPacketCallback(handle: UnsafeMutableRawPointer) {
        stateLock.lock()
        didClearCallback = true
        stateLock.unlock()
    }

    func stop(handle: UnsafeMutableRawPointer) {
        stateLock.lock()
        didStop = true
        stateLock.unlock()
    }
}

private let testPacketCallback: StunnelPacketCallback = { _, _, _ in }
