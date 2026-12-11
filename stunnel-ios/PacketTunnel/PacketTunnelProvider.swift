import NetworkExtension
import os.log

private final class PacketFlowBridge {
    weak var provider: PacketTunnelProvider?

    init(provider: PacketTunnelProvider) {
        self.provider = provider
    }

    func writePacket(_ packetPtr: UnsafePointer<UInt8>, length: Int) {
        guard length > 0 else {
            return
        }

        let family: Int32
        switch packetPtr[0] >> 4 {
        case 4:
            family = AF_INET
        case 6:
            family = AF_INET6
        default:
            return
        }

        let data = Data(bytes: packetPtr, count: length)
        provider?.packetFlow.writePackets([data], withProtocols: [NSNumber(value: family)])
    }
}

class PacketTunnelProvider: NEPacketTunnelProvider {

    private let session: PacketTunnelSession

    override init() {
        self.session = PacketTunnelSession()
        super.init()
    }

    init(runtimeCoordinator: PacketTunnelRuntimeCoordinator) {
        self.session = PacketTunnelSession(coordinator: runtimeCoordinator)
        super.init()
    }

    deinit {
        session.stop()
    }

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        os_log(.info, "stunnel-ios: PacketTunnelProvider startTunnel initiated")

        // 1. Initialize logging in Stunnel core
        stunnel_init_logging()
        os_log(.info, "stunnel-ios: Stunnel core logging initialized")

        // 2. Load configuration from App Group and start core runtime
        os_log(.info, "stunnel-ios: Loading config from App Group...")
        let bridge = PacketFlowBridge(provider: self)
        let packetContext = Unmanaged.passRetained(bridge).toOpaque()
        let config: VPNConfig
        do {
            config = try session.start(
                packetContext: packetContext,
                callback: packetFlowCallback,
                releaseContext: {
                    Unmanaged<PacketFlowBridge>.fromOpaque(packetContext).release()
                }
            )
        } catch {
            os_log(.error, "stunnel-ios: CRITICAL - Failed to prepare runtime: %{public}@", error.localizedDescription)
            completionHandler(error)
            return
        }

        os_log(.info, "stunnel-ios: Config loaded successfully for mode: %{public}@", config.mode)

        // 3. Configure the tunnel
        let tunnelNetworkSettings: NEPacketTunnelNetworkSettings
        do {
            tunnelNetworkSettings = try TunnelNetworkSettingsBuilder.makeSettings(for: config)
        } catch {
            session.stop()
            os_log(.error, "stunnel-ios: Invalid tunnel network settings: %{public}@", error.localizedDescription)
            completionHandler(error)
            return
        }

        os_log(.info, "stunnel-ios: Setting tunnel network settings...")
        setTunnelNetworkSettings(tunnelNetworkSettings) { [weak self] error in
            guard let self = self else {
                completionHandler(error)
                return
            }
            if let error = error {
                os_log(.error, "stunnel-ios: Failed to set tunnel network settings: %{public}@", error.localizedDescription)
                self.session.stop()
                completionHandler(error)
                return
            }

            os_log(.info, "stunnel-ios: Tunnel settings applied. Starting Stunnel core...")
            // 4. Start reading packets from TUN
            os_log(.info, "stunnel-ios: Starting packet read loop")
            self.readPackets()

            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        os_log(.info, "stunnel-ios: stopTunnel reason: %d", reason.rawValue)

        session.stop()
        completionHandler()
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] (packets, _) in
            guard let self = self else { return }

            var stillRunning = true
            for packet in packets {
                if !self.session.processPacket(packet) {
                    stillRunning = false
                    break
                }
            }

            if stillRunning {
                self.readPackets()
            }
        }
    }
}

private let packetFlowCallback: StunnelPacketCallback = { context, packetPtr, length in
    guard let context, let packetPtr else {
        return
    }

    let bridge = Unmanaged<PacketFlowBridge>.fromOpaque(context).takeUnretainedValue()
    bridge.writePacket(packetPtr, length: length)
}
