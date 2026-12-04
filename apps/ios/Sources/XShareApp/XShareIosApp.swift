import SwiftUI

@main
struct XShareIosApp: App {
    @StateObject private var engine = XspTransferEngine()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        XspTransferEngine.registerBackgroundTasks()
    }

    var body: some Scene {
        WindowGroup {
            XShareRootView(engine: engine)
                .onAppear {
                    engine.startServices()
                }
                .onChange(of: scenePhase) { phase in
                    engine.handleScenePhaseChanged(
                        isActive: phase == .active,
                        isBackground: phase == .background
                    )
                }
        }
    }
}
