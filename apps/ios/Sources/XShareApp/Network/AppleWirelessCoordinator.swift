import CoreBluetooth
import CryptoKit
import Darwin
import Foundation
import Network
import NetworkExtension
import UIKit

#if canImport(WiFiAware)
import WiFiAware
#endif

public struct DiscoveredPeer: Identifiable, Equatable, Sendable {
    public var id: String { deviceIdHex }
    public let deviceId: Data
    public let deviceIdHex: String
    public let deviceName: String
    public let deviceModel: String
    public let osType: XspOsType
    public let host: String
    public let quicPort: UInt16
    public let tcpPort: UInt16
    public let maxStreams: UInt16
    public let maxChunkSize: UInt32
    public var trusted: Bool
    public var signalQuality: Int
    public var transportLabel: String
    public var lastSeenMs: UInt64
    public var isVerified: Bool = false
    public var blePeripheralId: String? = nil
}

/// Full-duplex CoreBluetooth GATT byte stream channel bridging XSP v1.0 frames without Wi-Fi.
public final class BleGattByteChannel: @unchecked Sendable {
    private let lock = NSLock()
    private var inboundBuffer = Data()
    private var closed = false
    private var terminalError: Error?
    private var waiter: (need: Int, cont: CheckedContinuation<Data, Error>)?
    private let sendHandler: @Sendable (Data) -> Void
    private let closeHandler: @Sendable () -> Void

    public init(sendHandler: @escaping @Sendable (Data) -> Void, closeHandler: @escaping @Sendable () -> Void) {
        self.sendHandler = sendHandler
        self.closeHandler = closeHandler
    }

    public func pushInbound(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        var readyCont: CheckedContinuation<Data, Error>?
        var resultData: Data?
        lock.lock()
        inboundBuffer.append(chunk)
        if let w = waiter, inboundBuffer.count >= w.need {
            resultData = Data(inboundBuffer.prefix(w.need))
            inboundBuffer.removeFirst(w.need)
            waiter = nil
            readyCont = w.cont
        }
        lock.unlock()
        if let cont = readyCont, let data = resultData {
            cont.resume(returning: data)
        }
    }

    public func send(_ data: Data) throws {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed {
            throw XspProtocolError.malformedFrame("BLE GATT channel closed")
        }
        sendHandler(data)
    }

    public func readExact(_ count: Int) async throws -> Data {
        if count == 0 { return Data() }
        return try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if inboundBuffer.count >= count {
                let slice = Data(inboundBuffer.prefix(count))
                inboundBuffer.removeFirst(count)
                lock.unlock()
                cont.resume(returning: slice)
                return
            }
            if closed {
                let err = terminalError ?? XspProtocolError.malformedFrame("BLE GATT EOF")
                lock.unlock()
                cont.resume(throwing: err)
                return
            }
            if let prev = waiter {
                waiter = nil
                lock.unlock()
                prev.cont.resume(throwing: XspProtocolError.malformedFrame("Concurrent BLE read unsupported"))
                cont.resume(throwing: XspProtocolError.malformedFrame("Concurrent BLE read unsupported"))
                return
            }
            waiter = (count, cont)
            lock.unlock()
        }
    }

    public func close(error: Error? = nil) {
        var pending: CheckedContinuation<Data, Error>?
        var shouldNotify = false
        lock.lock()
        if !closed {
            closed = true
            terminalError = error ?? XspProtocolError.malformedFrame("BLE GATT closed")
            pending = waiter?.cont
            waiter = nil
            shouldNotify = true
        }
        lock.unlock()
        if let pending {
            pending.resume(throwing: terminalError ?? XspProtocolError.malformedFrame("BLE GATT closed"))
        }
        if shouldNotify {
            closeHandler()
        }
    }
}

/// Coordinates iOS Bonjour (`_xshare._tcp`), thread-safe UDP multicast/broadcast XSP discovery (`48554`),
/// CoreBluetooth GATT offline peer-to-peer transport + background state restoration, and NEHotspotConfiguration joining.
public final class AppleWirelessCoordinator: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralDelegate, CBPeripheralManagerDelegate {
    public static let xshareServiceUUID = CBUUID(string: XspConstants.bleServiceUUID)
    public static let xshareRxCharUUID = CBUUID(string: XspConstants.bleRxCharUUID)
    public static let xshareTxCharUUID = CBUUID(string: XspConstants.bleTxCharUUID)
    public static let xshareInfoCharUUID = CBUUID(string: XspConstants.bleInfoCharUUID)

    private static let bleCentralRestoreId = "com.xshare.ios.ble.central"
    private static let blePeripheralRestoreId = "com.xshare.ios.ble.peripheral"

    @Published public var peers: [DiscoveredPeer] = []
    @Published public var bleStateText: String = "Checking BLE..."
    @Published public var bleAvailable: Bool = false
    @Published public var wifiAwareSupported: Bool = false
    @Published public var localIpv4: String = "Unavailable"
    @Published public var hotspotNotice: String = ""

    public var onIncomingBleChannel: ((String, BleGattByteChannel) -> Void)?

    private let identity: XspDeviceIdentity
    private let deviceModelName = AppleWirelessCoordinator.hardwareModel()

    // Lock-protected thread-safe config mirror (prevents cross-thread @MainActor / Combine races)
    private let configLock = NSLock()
    private var cachedDeviceName: String = "iPhone"
    private var cachedQuicPort: UInt16 = XspConstants.quicPort
    private var cachedTcpPort: UInt16 = XspConstants.tcpPort
    private var cachedDiscoverable: Bool = true
    private var backgroundBleEnabled: Bool = true

    private var central: CBCentralManager?
    private var peripheral: CBPeripheralManager?
    private var browser: NWBrowser?

    private let udpLock = NSLock()
    private var udpFd: Int32 = -1
    private var udpRunning = false
    private let udpQueue = DispatchQueue(label: "com.xshare.ios.udp", qos: .utility)
    private var announceWorkItem: DispatchWorkItem?

    private var gattServiceAdded = false
    private var gattServiceRegistered = false
    private var serverTxChar: CBMutableCharacteristic?
    private var serverRxChar: CBMutableCharacteristic?
    private var serverInfoChar: CBMutableCharacteristic?
    private var subscribedCentrals: [String: CBCentral] = [:]
    private var serverChannels: [String: BleGattByteChannel] = [:]
    private var serverNotifyQueues: [String: [Data]] = [:]

    private var discoveredPeripherals: [String: CBPeripheral] = [:]
    private var pendingClientOpens: [String: CheckedContinuation<BleGattByteChannel, Error>] = [:]
    private var clientRxChars: [String: CBCharacteristic] = [:]
    private var clientChannels: [String: BleGattByteChannel] = [:]
    private var clientWriteQueues: [String: [Data]] = [:]
    private var clientWriteInFlight: Set<String> = []

    public init(identity: XspDeviceIdentity) {
        self.identity = identity
        super.init()

        #if canImport(WiFiAware)
        if #available(iOS 26.0, *) {
            self.wifiAwareSupported = true
        }
        #endif
    }

    public func syncConfig(
        deviceName: String? = nil,
        quicPort: UInt16? = nil,
        tcpPort: UInt16? = nil,
        discoverable: Bool? = nil,
        backgroundEnabled: Bool? = nil
    ) {
        configLock.lock()
        if let deviceName { cachedDeviceName = deviceName }
        if let quicPort { cachedQuicPort = quicPort }
        if let tcpPort { cachedTcpPort = tcpPort }
        if let discoverable { cachedDiscoverable = discoverable }
        if let backgroundEnabled { backgroundBleEnabled = backgroundEnabled }
        configLock.unlock()

        if let discoverable, peripheral?.state == .poweredOn {
            DispatchQueue.main.async {
                if discoverable && self.gattServiceRegistered {
                    self.advertiseBleBeacon()
                } else {
                    self.peripheral?.stopAdvertising()
                }
            }
        }
    }

    private func snapshotConfig() -> (name: String, quicPort: UInt16, tcpPort: UInt16, discoverable: Bool, background: Bool) {
        configLock.lock()
        defer { configLock.unlock() }
        return (cachedDeviceName, cachedQuicPort, cachedTcpPort, cachedDiscoverable, backgroundBleEnabled)
    }

    public func startDiscovery() {
        refreshLocalIp()
        if central == nil {
            let opts: [String: Any] = [
                CBCentralManagerOptionRestoreIdentifierKey: Self.bleCentralRestoreId,
                CBCentralManagerOptionShowPowerAlertKey: false,
            ]
            central = CBCentralManager(delegate: self, queue: .main, options: opts)
        }
        if peripheral == nil {
            let opts: [String: Any] = [
                CBPeripheralManagerOptionRestoreIdentifierKey: Self.blePeripheralRestoreId,
                CBPeripheralManagerOptionShowPowerAlertKey: false,
            ]
            peripheral = CBPeripheralManager(delegate: self, queue: .main, options: opts)
        }
        startBonjourBrowser()
        startUdpDiscoveryLoop()
    }

    public func refreshDiscovery() {
        refreshLocalIp()
        browser?.cancel()
        browser = nil
        startBonjourBrowser()
        udpQueue.async { [weak self] in
            self?.sendUdpAnnounceOnce()
        }
        if let p = peripheral, p.state == .poweredOn, gattServiceRegistered {
            advertiseBleBeacon()
        }
    }

    public func pauseNetworkSocketsForBackground() {
        browser?.cancel()
        browser = nil
        stopUdpLoopOnly()
    }

    public func resumeNetworkSocketsFromBackground() {
        refreshLocalIp()
        startBonjourBrowser()
        startUdpDiscoveryLoop()
        if let c = central, c.state == .poweredOn {
            c.scanForPeripherals(withServices: [Self.xshareServiceUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        }
        if let p = peripheral, p.state == .poweredOn, gattServiceRegistered, snapshotConfig().discoverable {
            advertiseBleBeacon()
        }
    }

    public func stop() {
        browser?.cancel()
        browser = nil
        stopUdpLoopOnly()
        central?.stopScan()
        if peripheral?.state == .poweredOn {
            peripheral?.stopAdvertising()
        }
    }

    private func stopUdpLoopOnly() {
        udpLock.lock()
        udpRunning = false
        announceWorkItem?.cancel()
        announceWorkItem = nil
        let fd = udpFd
        udpFd = -1
        udpLock.unlock()
        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    public func isSelfPeer(deviceId: Data, deviceIdHex: String, host: String, quicPort: UInt16 = 0, tcpPort: UInt16 = 0) -> Bool {
        if deviceId == identity.deviceId || deviceIdHex.lowercased() == identity.deviceIdHex.lowercased() {
            return true
        }
        if deviceIdHex.count >= 16 && identity.deviceIdHex.lowercased().hasPrefix(String(deviceIdHex.prefix(16)).lowercased()) {
            return true
        }
        let cleanHost = host.components(separatedBy: "%").first ?? host
        let localIps = Self.allLocalAddresses()
        let cfg = snapshotConfig()
        let isLocalHost = localIps.contains(cleanHost) || cleanHost == "127.0.0.1" || cleanHost == "::1" || cleanHost == "localhost"
        let isOwnPort = (quicPort > 0 && quicPort == cfg.quicPort) || (tcpPort > 0 && tcpPort == cfg.tcpPort) || (quicPort == 0 && tcpPort == 0)
        return isLocalHost && isOwnPort
    }

    @discardableResult
    public func injectDirectPeer(host: String, quicPort: UInt16 = XspConstants.quicPort, tcpPort: UInt16 = XspConstants.tcpPort, name: String? = nil) -> DiscoveredPeer? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let localIps = Self.allLocalAddresses()
        if localIps.contains(trimmed) || trimmed == "127.0.0.1" || trimmed == "::1" || trimmed == "localhost" {
            DispatchQueue.main.async {
                self.hotspotNotice = "Skipped own device IP (\(trimmed))."
            }
            return nil
        }
        if let existingVerified = peers.first(where: { $0.isVerified && $0.host == trimmed }) {
            return existingVerified
        }
        let synthId = Data(trimmed.utf8).padded(to: 16)
        let peer = DiscoveredPeer(
            deviceId: synthId,
            deviceIdHex: synthId.hexString,
            deviceName: name ?? "Device (\(trimmed))",
            deviceModel: "Direct IP",
            osType: .unknown,
            host: trimmed,
            quicPort: quicPort,
            tcpPort: tcpPort,
            maxStreams: 8,
            maxChunkSize: XspConstants.defaultChunkSize,
            trusted: false,
            signalQuality: 95,
            transportLabel: "Direct Wi-Fi",
            lastSeenMs: UInt64(Date().timeIntervalSince1970 * 1000),
            isVerified: false
        )
        upsertPeer(peer)
        return peer
    }

    public func promoteVerifiedPeer(_ verifiedPeer: DiscoveredPeer, replacingSyntheticId: String? = nil) {
        if isSelfPeer(deviceId: verifiedPeer.deviceId, deviceIdHex: verifiedPeer.deviceIdHex, host: verifiedPeer.host, quicPort: verifiedPeer.quicPort, tcpPort: verifiedPeer.tcpPort) {
            return
        }
        DispatchQueue.main.async {
            if let oldId = replacingSyntheticId, oldId != verifiedPeer.id {
                self.peers.removeAll { $0.id == oldId }
            }
            self.peers.removeAll { !$0.isVerified && $0.host == verifiedPeer.host && $0.id != verifiedPeer.id }
            var merged = verifiedPeer
            merged.isVerified = true
            if let idx = self.peers.firstIndex(where: { $0.id == merged.id }) {
                merged.trusted = self.peers[idx].trusted
                if merged.blePeripheralId == nil {
                    merged.blePeripheralId = self.peers[idx].blePeripheralId
                }
                self.peers[idx] = merged
            } else {
                self.peers.insert(merged, at: 0)
            }
        }
    }

    /// Joins an Android Local-Only Hotspot or Windows Wi-Fi Direct Legacy AP when no router exists.
    public func joinPeerHotspot(ssid: String, passphrase: String) {
        let config = NEHotspotConfiguration(ssid: ssid, passphrase: passphrase, isWEP: false)
        config.joinOnce = true
        NEHotspotConfigurationManager.shared.apply(config) { [weak self] error in
            DispatchQueue.main.async {
                if let error {
                    self?.hotspotNotice = "Hotspot join error: \(error.localizedDescription)"
                } else {
                    self?.hotspotNotice = "Connected to \(ssid). Refreshing peers..."
                    self?.refreshDiscovery()
                }
            }
        }
    }

    // MARK: - Bonjour (Network.framework)
    private func startBonjourBrowser() {
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let br = NWBrowser(for: .bonjour(type: "_xshare._tcp", domain: "local."), using: params)
        br.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            let myName = self.snapshotConfig().name
            for res in results {
                if case let .service(name, _, _, _) = res.endpoint {
                    if name == myName { continue }
                    self.resolveBonjourEndpoint(res.endpoint, serviceName: name)
                }
            }
        }
        br.stateUpdateHandler = { _ in }
        br.start(queue: .main)
        browser = br
    }

    private func resolveBonjourEndpoint(_ endpoint: Network.NWEndpoint, serviceName: String) {
        let conn = NWConnection(to: endpoint, using: .tcp)
        conn.stateUpdateHandler = { [weak self, weak conn] state in
            if case .ready = state,
               let remote = conn?.currentPath?.remoteEndpoint,
               case let .hostPort(host, port) = remote {
                let ipStr = "\(host)".components(separatedBy: "%").first ?? "\(host)"
                if let self, !self.isSelfPeer(deviceId: Data(), deviceIdHex: "", host: ipStr, quicPort: port.rawValue, tcpPort: port.rawValue) {
                    self.injectDirectPeer(host: ipStr, quicPort: XspConstants.quicPort, tcpPort: port.rawValue, name: serviceName)
                }
                conn?.cancel()
            } else if case .failed = state {
                conn?.cancel()
            }
        }
        conn.start(queue: .main)
    }

    // MARK: - UDP Discovery (XSP 48554)
    private func startUdpDiscoveryLoop() {
        udpLock.lock()
        if udpRunning {
            udpLock.unlock()
            return
        }
        udpRunning = true
        udpLock.unlock()

        udpQueue.async { [weak self] in
            guard let self else { return }
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else {
                self.udpLock.lock()
                self.udpRunning = false
                self.udpLock.unlock()
                return
            }

            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

            var tv = timeval(tv_sec: 2, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = XspConstants.discoveryPort.bigEndian
            addr.sin_addr = in_addr(s_addr: INADDR_ANY.bigEndian)

            let bindOk = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindOk == 0 else {
                Darwin.close(fd)
                self.udpLock.lock()
                self.udpRunning = false
                self.udpLock.unlock()
                return
            }

            var mreq = ip_mreq()
            mreq.imr_multiaddr.s_addr = inet_addr(XspConstants.multicastGroupV4)
            mreq.imr_interface.s_addr = INADDR_ANY.bigEndian
            setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, socklen_t(MemoryLayout<ip_mreq>.size))

            self.udpLock.lock()
            if !self.udpRunning {
                self.udpLock.unlock()
                Darwin.close(fd)
                return
            }
            self.udpFd = fd
            self.udpLock.unlock()

            self.scheduleNextAnnounce()

            var buf = [UInt8](repeating: 0, count: 4096)
            while true {
                self.udpLock.lock()
                let keepGoing = self.udpRunning && self.udpFd == fd
                self.udpLock.unlock()
                if !keepGoing { break }

                var srcAddr = sockaddr_in()
                var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &srcAddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, &buf, buf.count, 0, $0, &srcLen)
                    }
                }
                if n < 0 {
                    let err = errno
                    if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                        continue
                    }
                    if err == EBADF || err == ENOTSOCK {
                        break
                    }
                    usleep(150_000)
                    continue
                }
                if n == 0 {
                    usleep(50_000)
                    continue
                }

                let data = Data(buf[0..<n])
                guard let frame = try? XspFrame.decode(data),
                      frame.header.senderDeviceId != self.identity.deviceId else { continue }

                if frame.header.msgType == .discoveryAnnounce,
                   let ann = try? XspCodec.decodeDiscoveryAnnounce(frame.payload) {
                    let ipStr = Self.ipv4String(from: srcAddr.sin_addr)
                    guard !ipStr.isEmpty else { continue }
                    let peer = DiscoveredPeer(
                        deviceId: frame.header.senderDeviceId,
                        deviceIdHex: frame.header.senderDeviceId.hexString,
                        deviceName: ann.deviceName,
                        deviceModel: ann.deviceModel,
                        osType: ann.osType,
                        host: ipStr,
                        quicPort: ann.quicPort,
                        tcpPort: ann.tcpPort,
                        maxStreams: ann.maxStreams,
                        maxChunkSize: ann.maxChunkSize,
                        trusted: false,
                        signalQuality: 95,
                        transportLabel: ann.quicPort > 0 ? "Wi-Fi QUIC / TLS" : "Wi-Fi TLS 1.3",
                        lastSeenMs: UInt64(Date().timeIntervalSince1970 * 1000),
                        isVerified: true
                    )
                    self.promoteVerifiedPeer(peer)
                } else if frame.header.msgType == .discoveryQuery {
                    self.sendUdpAnnounceOnce()
                }
            }
        }
    }

    private func scheduleNextAnnounce() {
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.udpLock.lock()
            let active = self.udpRunning && self.udpFd >= 0
            self.udpLock.unlock()
            guard active else { return }
            self.sendUdpAnnounceOnce()
            self.scheduleNextAnnounce()
        }
        udpLock.lock()
        announceWorkItem = item
        let active = udpRunning
        udpLock.unlock()
        if active {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3.0, execute: item)
        }
    }

    public func sendUdpAnnounceOnce() {
        let cfg = snapshotConfig()
        guard cfg.discoverable else { return }

        udpLock.lock()
        let fd = udpFd
        udpLock.unlock()
        guard fd >= 0 else { return }

        let payload = DiscoveryAnnouncePayload(
            osType: .iOS,
            transportMask: XspConstants.transportQuicLan | XspConstants.transportTcpTls | XspConstants.transportBle,
            quicPort: cfg.quicPort,
            tcpPort: cfg.tcpPort,
            maxStreams: 8,
            maxChunkSize: XspConstants.defaultChunkSize,
            ed25519Pubkey: identity.publicKey32,
            deviceName: cfg.name,
            deviceModel: deviceModelName
        )
        guard let encodedPayload = try? XspCodec.encodeDiscoveryAnnounce(payload) else { return }
        let msgId = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let header = XspHeader(
            msgType: .discoveryAnnounce,
            messageId: msgId,
            senderDeviceId: identity.deviceId,
            receiverDeviceId: Data(repeating: 0, count: 16),
            timestampMs: UInt64(Date().timeIntervalSince1970 * 1000)
        )
        guard let packet = try? XspFrame(header: header, payload: encodedPayload).encode() else { return }

        var targets = [XspConstants.multicastGroupV4, "255.255.255.255"]
        if let subnetBcast = currentSubnetBroadcast() {
            targets.append(subnetBcast)
        }
        for targetIp in Set(targets) {
            var dest = sockaddr_in()
            dest.sin_family = sa_family_t(AF_INET)
            dest.sin_port = XspConstants.discoveryPort.bigEndian
            dest.sin_addr.s_addr = inet_addr(targetIp)
            packet.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                withUnsafePointer(to: &dest) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        _ = sendto(fd, base, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }
    }

    public func openBleClientChannel(peripheralUUID: String) async throws -> BleGattByteChannel {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.main.async {
                guard let central = self.central, central.state == .poweredOn,
                      let periph = self.discoveredPeripherals[peripheralUUID] else {
                    cont.resume(throwing: XspProtocolError.malformedFrame("BLE peripheral unavailable"))
                    return
                }
                if let prev = self.clientChannels.removeValue(forKey: peripheralUUID) {
                    prev.close()
                }
                self.clientRxChars.removeValue(forKey: peripheralUUID)
                self.clientWriteQueues.removeValue(forKey: peripheralUUID)
                self.clientWriteInFlight.remove(peripheralUUID)
                self.pendingClientOpens[peripheralUUID] = cont
                periph.delegate = self
                central.connect(periph, options: nil)
            }
        }
    }

    // MARK: - CoreBluetooth Central + State Restoration
    public func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        if let peripherals = dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral] {
            for p in peripherals {
                p.delegate = self
                discoveredPeripherals[p.identifier.uuidString] = p
            }
        }
    }

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        bleAvailable = (central.state == .poweredOn)
        switch central.state {
        case .poweredOn:
            bleStateText = "BLE Active (Background Ready)"
            central.scanForPeripherals(withServices: [Self.xshareServiceUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        case .unauthorized:
            bleStateText = "Bluetooth Permission Needed"
        case .poweredOff:
            bleStateText = "Bluetooth Off"
        default:
            bleStateText = "BLE Off / Unavailable"
        }
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        let advName = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name
        let periphUUID = peripheral.identifier.uuidString
        discoveredPeripherals[periphUUID] = peripheral

        if let serviceDict = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data],
           let raw = serviceDict[Self.xshareServiceUUID],
           raw.count == 20,
           raw[raw.startIndex] == 0x58, raw[raw.startIndex + 1] == 0x53, raw[raw.startIndex + 2] == 0x10 {
            let os = XspOsType(rawValue: raw[raw.startIndex + 3]) ?? .unknown
            let prefix = Data(raw[(raw.startIndex + 4)..<(raw.startIndex + 12)])
            let port = raw.readUInt16BE(at: 13)
            let ipBytes = Data(raw[(raw.startIndex + 15)..<(raw.startIndex + 19)])
            let hasIp = ipBytes.contains(where: { $0 != 0 }) && port > 0
            let host = hasIp ? ipBytes.map(String.init).joined(separator: ".") : "ble://\(periphUUID)"
            let fullId = prefix.padded(to: 16)
            if isSelfPeer(deviceId: fullId, deviceIdHex: prefix.hexString, host: host, quicPort: hasIp ? port : 0, tcpPort: hasIp ? XspConstants.tcpPort : 0) {
                return
            }
            let peer = DiscoveredPeer(
                deviceId: fullId,
                deviceIdHex: fullId.hexString,
                deviceName: advName ?? (hasIp ? "BLE \(os.displayName) (\(prefix.hexString.prefix(6)))" : "Offline BLE (\(prefix.hexString.prefix(6)))"),
                deviceModel: hasIp ? os.displayName : "Bluetooth BLE (Offline P2P)",
                osType: os,
                host: host,
                quicPort: port,
                tcpPort: XspConstants.tcpPort,
                maxStreams: 8,
                maxChunkSize: XspConstants.defaultChunkSize,
                trusted: false,
                signalQuality: max(10, min(100, 100 + RSSI.intValue)),
                transportLabel: hasIp ? "BLE + Wi-Fi" : "Bluetooth BLE (Offline P2P)",
                lastSeenMs: UInt64(Date().timeIntervalSince1970 * 1000),
                isVerified: false,
                blePeripheralId: periphUUID
            )
            upsertPeer(peer)
            return
        }

        let advertisedUuids = advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] ?? []
        guard advertisedUuids.contains(Self.xshareServiceUUID) else { return }
        let digest = SHA256.hash(data: Data("BLE:\(periphUUID)".utf8))
        let prefix = Data(digest.prefix(8))
        let fullId = prefix.padded(to: 16)
        let host = "ble://\(periphUUID)"
        let peer = DiscoveredPeer(
            deviceId: fullId,
            deviceIdHex: fullId.hexString,
            deviceName: advName ?? "iOS BLE (\(prefix.hexString.prefix(6)))",
            deviceModel: "Bluetooth BLE (Offline P2P)",
            osType: .iOS,
            host: host,
            quicPort: XspConstants.quicPort,
            tcpPort: XspConstants.tcpPort,
            maxStreams: 8,
            maxChunkSize: XspConstants.defaultChunkSize,
            trusted: false,
            signalQuality: max(10, min(100, 100 + RSSI.intValue)),
            transportLabel: "Bluetooth BLE (Offline P2P)",
            lastSeenMs: UInt64(Date().timeIntervalSince1970 * 1000),
            isVerified: false,
            blePeripheralId: periphUUID
        )
        upsertPeer(peer)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices([Self.xshareServiceUUID])
    }

    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        let uid = peripheral.identifier.uuidString
        if let cont = pendingClientOpens.removeValue(forKey: uid) {
            cont.resume(throwing: error ?? XspProtocolError.malformedFrame("BLE connect failed"))
        }
        clientChannels.removeValue(forKey: uid)?.close(error: error)
    }

    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        let uid = peripheral.identifier.uuidString
        if let cont = pendingClientOpens.removeValue(forKey: uid) {
            cont.resume(throwing: error ?? XspProtocolError.malformedFrame("BLE disconnected"))
        }
        clientChannels.removeValue(forKey: uid)?.close(error: error)
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let uid = peripheral.identifier.uuidString
        guard error == nil, let svc = peripheral.services?.first(where: { $0.uuid == Self.xshareServiceUUID }) else {
            if let cont = pendingClientOpens.removeValue(forKey: uid) {
                cont.resume(throwing: error ?? XspProtocolError.malformedFrame("XShare GATT service missing"))
            }
            return
        }
        peripheral.discoverCharacteristics([Self.xshareRxCharUUID, Self.xshareTxCharUUID], for: svc)
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        let uid = peripheral.identifier.uuidString
        guard error == nil,
              let rx = service.characteristics?.first(where: { $0.uuid == Self.xshareRxCharUUID }),
              let tx = service.characteristics?.first(where: { $0.uuid == Self.xshareTxCharUUID }) else {
            if let cont = pendingClientOpens.removeValue(forKey: uid) {
                cont.resume(throwing: error ?? XspProtocolError.malformedFrame("XShare GATT RX/TX missing"))
            }
            return
        }
        clientRxChars[uid] = rx
        peripheral.setNotifyValue(true, for: tx)
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        let uid = peripheral.identifier.uuidString
        guard characteristic.uuid == Self.xshareTxCharUUID else { return }
        guard let cont = pendingClientOpens.removeValue(forKey: uid) else { return }
        if let error {
            cont.resume(throwing: error)
            return
        }
        let channel = BleGattByteChannel(
            sendHandler: { [weak self] bytes in
                DispatchQueue.main.async {
                    self?.enqueueClientWrite(uid: uid, data: bytes)
                }
            },
            closeHandler: { [weak self] in
                DispatchQueue.main.async {
                    if let p = self?.discoveredPeripherals[uid] {
                        self?.central?.cancelPeripheralConnection(p)
                    }
                    self?.clientChannels.removeValue(forKey: uid)
                    self?.clientWriteQueues.removeValue(forKey: uid)
                    self?.clientWriteInFlight.remove(uid)
                }
            }
        )
        clientChannels[uid] = channel
        cont.resume(returning: channel)
    }

    public func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        let uid = peripheral.identifier.uuidString
        clientWriteInFlight.remove(uid)
        if let error {
            clientChannels.removeValue(forKey: uid)?.close(error: error)
            return
        }
        flushClientWriteQueue(uid: uid)
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard error == nil, characteristic.uuid == Self.xshareTxCharUUID, let val = characteristic.value else { return }
        clientChannels[peripheral.identifier.uuidString]?.pushInbound(val)
    }

    private func enqueueClientWrite(uid: String, data: Data) {
        guard !data.isEmpty, let periph = discoveredPeripherals[uid] else { return }
        let maxLen = max(20, min(180, periph.maximumWriteValueLength(for: .withResponse)))
        var q = clientWriteQueues[uid] ?? []
        var offset = 0
        while offset < data.count {
            let end = min(data.count, offset + maxLen)
            q.append(data.subdata(in: offset..<end))
            offset = end
        }
        clientWriteQueues[uid] = q
        flushClientWriteQueue(uid: uid)
    }

    private func flushClientWriteQueue(uid: String) {
        guard !clientWriteInFlight.contains(uid),
              var q = clientWriteQueues[uid], !q.isEmpty,
              let periph = discoveredPeripherals[uid],
              let rx = clientRxChars[uid] else { return }
        let next = q.removeFirst()
        clientWriteQueues[uid] = q
        clientWriteInFlight.insert(uid)
        periph.writeValue(next, for: rx, type: .withResponse)
    }

    // MARK: - CoreBluetooth Peripheral + State Restoration
    public func peripheralManager(_ peripheral: CBPeripheralManager, willRestoreState dict: [String: Any]) {
        if let services = dict[CBPeripheralManagerRestoredStateServicesKey] as? [CBMutableService],
           let svc = services.first(where: { $0.uuid == Self.xshareServiceUUID }) {
            gattServiceAdded = true
            gattServiceRegistered = true
            for ch in svc.characteristics ?? [] {
                if let mutable = ch as? CBMutableCharacteristic {
                    if mutable.uuid == Self.xshareRxCharUUID { serverRxChar = mutable }
                    else if mutable.uuid == Self.xshareTxCharUUID { serverTxChar = mutable }
                    else if mutable.uuid == Self.xshareInfoCharUUID { serverInfoChar = mutable }
                }
            }
        }
    }

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral.state == .poweredOn else { return }
        if !gattServiceAdded {
            setupGattServiceIfNeeded(peripheral)
        } else if gattServiceRegistered && snapshotConfig().discoverable {
            advertiseBleBeacon()
        }
    }

    private func setupGattServiceIfNeeded(_ pm: CBPeripheralManager) {
        guard !gattServiceAdded else { return }
        let rx = CBMutableCharacteristic(type: Self.xshareRxCharUUID, properties: [.write, .writeWithoutResponse], value: nil, permissions: [.writeable])
        let tx = CBMutableCharacteristic(type: Self.xshareTxCharUUID, properties: [.notify, .indicate, .read], value: nil, permissions: [.readable])
        let info = CBMutableCharacteristic(type: Self.xshareInfoCharUUID, properties: [.read], value: nil, permissions: [.readable])
        let service = CBMutableService(type: Self.xshareServiceUUID, primary: true)
        service.characteristics = [rx, tx, info]
        serverRxChar = rx
        serverTxChar = tx
        serverInfoChar = info
        gattServiceAdded = true
        pm.add(service)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard error == nil else {
            gattServiceAdded = false
            return
        }
        gattServiceRegistered = true
        if peripheral.state == .poweredOn && snapshotConfig().discoverable {
            advertiseBleBeacon()
        }
    }

    public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error {
            DispatchQueue.main.async {
                self.hotspotNotice = "BLE advertising notice: \(error.localizedDescription)"
            }
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
        if request.characteristic.uuid == Self.xshareInfoCharUUID {
            let infoData = buildInfoCharacteristicData()
            if request.offset <= infoData.count {
                request.value = infoData.subdata(in: request.offset..<infoData.count)
                peripheral.respond(to: request, withResult: .success)
                return
            }
        }
        peripheral.respond(to: request, withResult: .invalidOffset)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
        guard characteristic.uuid == Self.xshareTxCharUUID else { return }
        subscribedCentrals[central.identifier.uuidString] = central
        _ = getOrCreateServerChannel(for: central)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for req in requests where req.characteristic.uuid == Self.xshareRxCharUUID {
            subscribedCentrals[req.central.identifier.uuidString] = req.central
            let channel = getOrCreateServerChannel(for: req.central)
            if let data = req.value, !data.isEmpty {
                channel.pushInbound(data)
            }
        }
        if let first = requests.first {
            peripheral.respond(to: first, withResult: .success)
        }
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        for uid in Array(serverNotifyQueues.keys) {
            flushServerNotifyQueue(centralId: uid)
        }
    }

    private func getOrCreateServerChannel(for central: CBCentral) -> BleGattByteChannel {
        let uid = central.identifier.uuidString
        if let existing = serverChannels[uid] { return existing }
        let channel = BleGattByteChannel(
            sendHandler: { [weak self] bytes in
                DispatchQueue.main.async {
                    self?.enqueueServerNotify(centralId: uid, data: bytes)
                }
            },
            closeHandler: { [weak self] in
                DispatchQueue.main.async {
                    self?.serverChannels.removeValue(forKey: uid)
                    self?.serverNotifyQueues.removeValue(forKey: uid)
                }
            }
        )
        serverChannels[uid] = channel
        onIncomingBleChannel?(uid, channel)
        return channel
    }

    private func enqueueServerNotify(centralId: String, data: Data) {
        guard !data.isEmpty else { return }
        let maxLen = max(20, min(180, subscribedCentrals[centralId]?.maximumUpdateValueLength ?? 20))
        var q = serverNotifyQueues[centralId] ?? []
        var offset = 0
        while offset < data.count {
            let end = min(data.count, offset + maxLen)
            q.append(data.subdata(in: offset..<end))
            offset = end
        }
        serverNotifyQueues[centralId] = q
        flushServerNotifyQueue(centralId: centralId)
    }

    private func flushServerNotifyQueue(centralId: String) {
        guard let pm = peripheral, pm.state == .poweredOn,
              let tx = serverTxChar,
              let central = subscribedCentrals[centralId],
              var q = serverNotifyQueues[centralId] else { return }
        while !q.isEmpty {
            let chunk = q[0]
            let ok = pm.updateValue(chunk, for: tx, onSubscribedCentrals: [central])
            if !ok { break }
            q.removeFirst()
        }
        serverNotifyQueues[centralId] = q
    }

    private func buildInfoCharacteristicData() -> Data {
        let cfg = snapshotConfig()
        var out = Data([0x58, 0x53, 0x10, XspOsType.iOS.rawValue])
        out.append(identity.deviceId.prefix(16).padded(to: 16))
        out.appendBE(cfg.quicPort)
        let parts = Self.primaryWifiAddressAndBroadcast()?.ip.split(separator: ".").compactMap { UInt8($0) } ?? [0, 0, 0, 0]
        if parts.count == 4 { out.append(contentsOf: parts) }
        else { out.append(Data(repeating: 0, count: 4)) }
        let nameData = Data(cfg.name.utf8)
        out.appendBE(UInt16(min(nameData.count, 128)))
        out.append(nameData.prefix(128))
        return out
    }

    private func advertiseBleBeacon() {
        guard let pm = peripheral, pm.state == .poweredOn else { return }
        if pm.isAdvertising {
            pm.stopAdvertising()
        }
        let cfg = snapshotConfig()
        guard cfg.discoverable else { return }
        pm.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [Self.xshareServiceUUID],
            CBAdvertisementDataLocalNameKey: String(cfg.name.prefix(18)),
        ])
    }

    private func upsertPeer(_ incoming: DiscoveredPeer) {
        if isSelfPeer(deviceId: incoming.deviceId, deviceIdHex: incoming.deviceIdHex, host: incoming.host, quicPort: incoming.quicPort, tcpPort: incoming.tcpPort) {
            return
        }
        DispatchQueue.main.async {
            if !incoming.isVerified, self.peers.contains(where: { $0.isVerified && $0.host == incoming.host }) {
                return
            }
            if let idx = self.peers.firstIndex(where: { $0.deviceIdHex == incoming.deviceIdHex || ($0.host == incoming.host && $0.quicPort == incoming.quicPort) }) {
                var merged = incoming
                merged.trusted = self.peers[idx].trusted
                merged.isVerified = self.peers[idx].isVerified || incoming.isVerified
                self.peers[idx] = merged
            } else {
                self.peers.insert(incoming, at: 0)
            }
        }
    }

    private static func ipv4String(from addr: in_addr) -> String {
        var copy = addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &copy, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return ""
        }
        return String(cString: buf)
    }

    private static func allLocalAddresses() -> Set<String> {
        var ips: Set<String> = ["127.0.0.1", "::1", "localhost"]
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return ips }
        defer { freeifaddrs(first) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            if let sa = cur.pointee.ifa_addr {
                let family = Int32(sa.pointee.sa_family)
                if family == AF_INET {
                    let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    let ip = ipv4String(from: sin.sin_addr)
                    if !ip.isEmpty { ips.insert(ip) }
                } else if family == AF_INET6 {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let ok = getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
                    if ok == 0 {
                        let raw = String(cString: hostBuf).components(separatedBy: "%").first ?? ""
                        if !raw.isEmpty { ips.insert(raw) }
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return ips
    }

    private func refreshLocalIp() {
        let info = Self.primaryWifiAddressAndBroadcast()
        DispatchQueue.main.async {
            self.localIpv4 = info?.ip ?? "Unavailable"
        }
    }

    private func currentSubnetBroadcast() -> String? {
        Self.primaryWifiAddressAndBroadcast()?.broadcast
    }

    private static func primaryWifiAddressAndBroadcast() -> (ip: String, broadcast: String)? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp, !isLoopback, let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: cur.pointee.ifa_name)
                if name.hasPrefix("en") || name.hasPrefix("bridge") {
                    let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    let ip = ipv4String(from: sin.sin_addr)
                    guard !ip.isEmpty else {
                        ptr = cur.pointee.ifa_next
                        continue
                    }
                    var bcastIp = ip
                    if let maskSa = cur.pointee.ifa_netmask {
                        let maskSin = maskSa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                        let bAddr = in_addr(s_addr: sin.sin_addr.s_addr | ~maskSin.sin_addr.s_addr)
                        let computed = ipv4String(from: bAddr)
                        if !computed.isEmpty { bcastIp = computed }
                    }
                    return (ip, bcastIp)
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return nil
    }

    private static func hardwareModel() -> String {
        var sysinfo = utsname()
        uname(&sysinfo)
        return withUnsafePointer(to: &sysinfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) {
                String(cString: $0)
            }
        }
    }
}
