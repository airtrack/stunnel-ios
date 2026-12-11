import Foundation
import NetworkExtension

enum TunnelNetworkSettingsBuilder {
    static let tunnelLocalIP = "198.18.0.2"
    static let tunnelSubnetMask = "255.255.255.0"
    static let tunnelLocalIPv6 = "fd00:198:18::2"
    static let tunnelIPv6PrefixLength: NSNumber = 64
    static let dnsServers = ["8.8.8.8", "1.1.1.1"]
    static let mtu: NSNumber = 1500

    static func makeSettings(for config: VPNConfig) throws -> NEPacketTunnelNetworkSettings {
        let remoteIP = try config.parsedServerIP()
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteIP)

        let ipv4Settings = NEIPv4Settings(
            addresses: [tunnelLocalIP],
            subnetMasks: [tunnelSubnetMask]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]

        var excludedRoutes: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
        ]
        if VPNConfig.isIPv4Address(remoteIP) {
            excludedRoutes.append(
                NEIPv4Route(destinationAddress: remoteIP, subnetMask: "255.255.255.255")
            )
        }
        ipv4Settings.excludedRoutes = excludedRoutes

        let ipv6Settings = NEIPv6Settings(
            addresses: [tunnelLocalIPv6],
            networkPrefixLengths: [tunnelIPv6PrefixLength]
        )
        ipv6Settings.includedRoutes = [NEIPv6Route.default()]

        var excludedIPv6Routes: [NEIPv6Route] = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
        ]
        if VPNConfig.isIPv6Address(remoteIP) {
            excludedIPv6Routes.append(
                NEIPv6Route(destinationAddress: remoteIP, networkPrefixLength: 128)
            )
        }
        ipv6Settings.excludedRoutes = excludedIPv6Routes

        settings.ipv4Settings = ipv4Settings
        settings.ipv6Settings = ipv6Settings
        settings.dnsSettings = NEDNSSettings(servers: dnsServers)
        settings.mtu = mtu
        return settings
    }
}

typealias StunnelPacketCallback = @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<UInt8>?,
    Int
) -> Void

protocol VPNConfigLoading {
    func load() throws -> VPNConfig?
}

struct SharedVPNConfigLoader: VPNConfigLoading {
    func load() throws -> VPNConfig? {
        try VPNConfig.load()
    }
}

protocol PacketTunnelCoreManaging {
    func create(configJson: String) -> UnsafeMutableRawPointer?
    func setPacketCallback(
        handle: UnsafeMutableRawPointer,
        context: UnsafeMutableRawPointer?,
        callback: StunnelPacketCallback
    )
    func start(handle: UnsafeMutableRawPointer) -> Bool
    func processPacket(
        handle: UnsafeMutableRawPointer,
        packet: UnsafePointer<UInt8>,
        length: Int
    )
    func clearPacketCallback(handle: UnsafeMutableRawPointer)
    func stop(handle: UnsafeMutableRawPointer)
}

struct StunnelCoreManager: PacketTunnelCoreManaging {
    func create(configJson: String) -> UnsafeMutableRawPointer? {
        stunnel_create(configJson)
    }

    func setPacketCallback(
        handle: UnsafeMutableRawPointer,
        context: UnsafeMutableRawPointer?,
        callback: StunnelPacketCallback
    ) {
        stunnel_set_packet_callback(handle, context, callback)
    }

    func start(handle: UnsafeMutableRawPointer) -> Bool {
        stunnel_start(handle)
    }

    func processPacket(
        handle: UnsafeMutableRawPointer,
        packet: UnsafePointer<UInt8>,
        length: Int
    ) {
        stunnel_process_packet(handle, packet, length)
    }

    func clearPacketCallback(handle: UnsafeMutableRawPointer) {
        stunnel_clear_packet_callback(handle)
    }

    func stop(handle: UnsafeMutableRawPointer) {
        stunnel_stop(handle)
    }
}

struct PacketTunnelRuntimeHandle {
    let config: VPNConfig
    let handle: UnsafeMutableRawPointer
}

enum PacketTunnelRuntimeError: LocalizedError {
    case missingConfig
    case coreCreateFailed
    case coreStartFailed

    var errorDescription: String? {
        switch self {
        case .missingConfig:
            return "Failed to load configuration"
        case .coreCreateFailed:
            return "Failed to create Stunnel core runtime"
        case .coreStartFailed:
            return "Failed to start Stunnel core runtime"
        }
    }
}

final class PacketTunnelRuntimeCoordinator {
    private let configLoader: VPNConfigLoading
    private let coreManager: PacketTunnelCoreManaging
    private let runtimeConfigBuilder: (VPNConfig) throws -> String
    private let runtimeFileCleaner: () -> Void

    init(
        configLoader: VPNConfigLoading = SharedVPNConfigLoader(),
        coreManager: PacketTunnelCoreManaging = StunnelCoreManager(),
        runtimeConfigBuilder: @escaping (VPNConfig) throws -> String = { config in
            try config.makeRuntimeConfigJSON()
        },
        runtimeFileCleaner: @escaping () -> Void = {
            StunnelRuntimeConfigWriter().cleanup()
        }
    ) {
        self.configLoader = configLoader
        self.coreManager = coreManager
        self.runtimeConfigBuilder = runtimeConfigBuilder
        self.runtimeFileCleaner = runtimeFileCleaner
    }

    func makeRuntime(
        packetContext: UnsafeMutableRawPointer?,
        callback: StunnelPacketCallback
    ) throws -> PacketTunnelRuntimeHandle {
        guard let config = try configLoader.load() else {
            throw PacketTunnelRuntimeError.missingConfig
        }

        let configJson = try runtimeConfigBuilder(config)
        guard let handle = coreManager.create(configJson: configJson) else {
            runtimeFileCleaner()
            throw PacketTunnelRuntimeError.coreCreateFailed
        }

        coreManager.setPacketCallback(handle: handle, context: packetContext, callback: callback)
        guard coreManager.start(handle: handle) else {
            coreManager.clearPacketCallback(handle: handle)
            coreManager.stop(handle: handle)
            runtimeFileCleaner()
            throw PacketTunnelRuntimeError.coreStartFailed
        }

        return PacketTunnelRuntimeHandle(config: config, handle: handle)
    }

    func stopRuntime(handle: UnsafeMutableRawPointer?) {
        guard let handle else {
            return
        }

        coreManager.clearPacketCallback(handle: handle)
        coreManager.stop(handle: handle)
        runtimeFileCleaner()
    }
}

/// Synchronizes packet processing with runtime teardown so the native handle
/// can never be passed to `stunnel_process_packet` after `stunnel_stop`.
final class PacketTunnelSession {
    private let lock = NSLock()
    private let coordinator: PacketTunnelRuntimeCoordinator
    private let coreManager: PacketTunnelCoreManaging
    private var handle: UnsafeMutableRawPointer?
    private var releaseContext: (() -> Void)?

    init(
        coordinator: PacketTunnelRuntimeCoordinator = PacketTunnelRuntimeCoordinator(),
        coreManager: PacketTunnelCoreManaging = StunnelCoreManager()
    ) {
        self.coordinator = coordinator
        self.coreManager = coreManager
    }

    func start(
        packetContext: UnsafeMutableRawPointer?,
        callback: StunnelPacketCallback,
        releaseContext: @escaping () -> Void
    ) throws -> VPNConfig {
        lock.lock()
        defer { lock.unlock() }

        stopLocked()

        do {
            let runtime = try coordinator.makeRuntime(
                packetContext: packetContext,
                callback: callback
            )
            self.handle = runtime.handle
            self.releaseContext = releaseContext
            return runtime.config
        } catch {
            releaseContext()
            throw error
        }
    }

    @discardableResult
    func processPacket(_ packet: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        guard let handle else {
            return false
        }

        packet.withUnsafeBytes { ptr in
            if let baseAddress = ptr.baseAddress {
                coreManager.processPacket(
                    handle: handle,
                    packet: baseAddress.assumingMemoryBound(to: UInt8.self),
                    length: packet.count
                )
            }
        }
        return true
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        stopLocked()
    }

    private func stopLocked() {
        let currentHandle = handle
        handle = nil
        let cleanup = releaseContext
        releaseContext = nil

        coordinator.stopRuntime(handle: currentHandle)
        cleanup?()
    }
}
