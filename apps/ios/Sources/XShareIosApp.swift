import Foundation
import Network
import CoreBluetooth
import SwiftUI

#if canImport(WiFiAware)
import WiFiAware
#endif

/// iOS wireless discovery & transport coordinator using Network.framework (QUIC + Bonjour),
/// CoreBluetooth (20-byte XSP beacon), and optional Wi-Fi Aware capability detection.
public final class AppleWirelessCoordinator: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralManagerDelegate {
    public static let xshareServiceUUID = CBUUID(string: "78535031-5853-4841-5245-303030303031")
    @Published public var discoveredEndpoints: [String] = []
    @Published public var bleState: String = "Initializing"
    @Published public var wifiAwareSupported: Bool = false

    private var central: CBCentralManager?
    private var peripheral: CBPeripheralManager?
    private var browser: NWBrowser?

    public override init() {
        super.init()
        #if canImport(WiFiAware)
        if #available(iOS 26.0, *) {
            wifiAwareSupported = true
        }
        #endif
        central = CBCentralManager(delegate: self, queue: .main)
        peripheral = CBPeripheralManager(delegate: self, queue: .main)
    }

    public func startDiscovery() {
        let params = NWParameters.quic(alpn: ["xsp/1"])
        params.includePeerToPeer = true
        let descriptor = NWBrowser.Descriptor.bonjour(type: "_xshare._tcp", domain: "local.")
        let br = NWBrowser(for: descriptor, using: params)
        br.browseResultsChangedHandler = { [weak self] results, _ in
            self?.discoveredEndpoints = results.map { "\($0.endpoint)" }
        }
        br.start(queue: .main)
        browser = br
    }

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        bleState = central.state == .poweredOn ? "BLE Ready" : "BLE Unavailable"
        if central.state == .poweredOn {
            central.scanForPeripherals(withServices: [Self.xshareServiceUUID], options: nil)
        }
    }

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        if peripheral.state == .poweredOn {
            peripheral.startAdvertising([
                CBAdvertisementDataServiceUUIDsKey: [Self.xshareServiceUUID],
                CBAdvertisementDataLocalNameKey: UIDevice.current.name
            ])
        }
    }
}

@main
struct XShareIosApp: App {
    @StateObject private var coordinator = AppleWirelessCoordinator()

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 16) {
                Text("XShare iOS").font(.largeTitle.bold()).foregroundColor(.white)
                Text("Status: \(coordinator.bleState) • Wi-Fi Aware: \(coordinator.wifiAwareSupported ? "Yes" : "Fallback Bonjour/QUIC")")
                    .foregroundColor(.gray)
                List(coordinator.discoveredEndpoints, id: \.self) { ep in
                    Text(ep)
                }
                Button("Refresh Discovery") { coordinator.startDiscovery() }
                    .buttonStyle(.borderedProminent)
            }
            .padding()
            .background(Color(red: 0.04, green: 0.05, blue: 0.09))
            .preferredColorScheme(.dark)
            .onAppear { coordinator.startDiscovery() }
        }
    }
}
