import Foundation
import Network
import CoreBluetooth
import SwiftUI

public final class MacWirelessCoordinator: NSObject, ObservableObject, CBCentralManagerDelegate {
    @Published public var peers: [String] = []
    @Published public var statusText: String = "Bonjour + QUIC + CoreBluetooth Ready"
    private var browser: NWBrowser?
    private var listener: NWListener?
    private var central: CBCentralManager?

    public override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    public func startServices() {
        if let quicParams = try? NWParameters.quic(alpn: ["xsp/1"]),
           let l = try? NWListener(using: quicParams, on: 48555) {
            l.service = NWListener.Service(name: Host.current().localizedName ?? "Mac", type: "_xshare._tcp")
            l.start(queue: .main)
            listener = l
        }

        let br = NWBrowser(for: .bonjour(type: "_xshare._tcp", domain: "local."), using: .tcp)
        br.browseResultsChangedHandler = { [weak self] results, _ in
            self?.peers = results.map { "\($0.endpoint)" }
        }
        br.start(queue: .main)
        browser = br
    }

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        if central.state == .poweredOn {
            central.scanForPeripherals(withServices: [CBUUID(string: "78535031-5853-4841-5245-303030303031")])
        }
    }
}

@main
struct XShareMacApp: App {
    @StateObject private var coordinator = MacWirelessCoordinator()

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading, spacing: 14) {
                Text("XShare macOS").font(.title.bold())
                Text(coordinator.statusText).foregroundColor(.secondary)
                List(coordinator.peers, id: \.self) { p in Text(p) }
            }
            .padding(20)
            .frame(minWidth: 680, minHeight: 460)
            .preferredColorScheme(.dark)
            .onAppear { coordinator.startServices() }
        }
    }
}
