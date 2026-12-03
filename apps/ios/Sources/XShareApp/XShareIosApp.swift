import SwiftUI

@main
struct XShareIosApp: App {
    @StateObject private var engine = XspTransferEngine()

    var body: some Scene {
        WindowGroup {
            XShareRootView(engine: engine)
                .onAppear {
                    engine.startServices()
                }
        }
    }
}
