import BackgroundTasks
import SwiftUI

@main
struct ThreadBellApp: App {
    @State private var client = TrackerClient.shared

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(client)
        }
        .backgroundTask(.appRefresh(TrackerClient.taskID)) {
            TrackerClient.scheduleNextRefresh()
            await TrackerClient.shared.refresh()
        }
    }
}
