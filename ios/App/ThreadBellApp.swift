import BackgroundTasks
import SwiftUI

@main
struct ThreadBellApp: App {
    @State private var client = TrackerClient.shared

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(client)
                .onOpenURL { url in
                    guard url.scheme == "threadbell",
                          url.host == "pair",
                          let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
                    else { return }
                    if let host = comps.queryItems?.first(where: { $0.name == "host" })?.value {
                        client.hostURL = host
                    }
                    if let token = comps.queryItems?.first(where: { $0.name == "token" })?.value {
                        client.pairingToken = token
                    }
                    Task { await client.refresh() }
                }
        }
        .backgroundTask(.appRefresh(TrackerClient.taskID)) {
            TrackerClient.scheduleNextRefresh()
            await TrackerClient.shared.refresh()
        }
    }
}
