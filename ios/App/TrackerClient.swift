import BackgroundTasks
import Foundation
import Observation
import UserNotifications

@MainActor @Observable
final class TrackerClient {
    static let shared = TrackerClient()
    nonisolated static let taskID = "io.github.eric-rolph.thread-bell.check"

    var hostURL: String = UserDefaults.standard.string(forKey: "tb_host") ?? "http://127.0.0.1:17840" {
        didSet { UserDefaults.standard.set(hostURL, forKey: "tb_host") }
    }
    var pairingToken: String = UserDefaults.standard.string(forKey: "tb_token") ?? "" {
        didSet { UserDefaults.standard.set(pairingToken, forKey: "tb_token") }
    }
    var settings = Core.Settings()

    private(set) var threads: [Core.ThreadItem] = []
    private(set) var alerts: [Core.AlertItem] = []
    private(set) var forensics: Core.ForensicAuditSummary?
    private(set) var pulse: Core.GlobalPulseSummary?
    private(set) var xray: Core.XraySummary?
    private(set) var health: Core.HealthSummary?
    private(set) var observerActive = false
    private(set) var lastSync: Date?
    private(set) var statusText = "Not paired yet"
    private(set) var isSyncing = false

    private var rustState: String?

    func refresh() async {
        guard !isSyncing else { return }
        guard let base = normalizedBaseURL() else {
            statusText = "Enter a valid desktop host URL"
            return
        }
        isSyncing = true
        defer { isSyncing = false }

        var req = URLRequest(url: base.appending(path: "/api/v1/snapshot"))
        req.timeoutInterval = 8
        if !pairingToken.isEmpty {
            req.setValue("Bearer \(pairingToken)", forHTTPHeaderField: "Authorization")
        }
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
                statusText = "Unauthorized or host unreachable"
                return
            }
            let now = Int(Date.now.timeIntervalSince1970)
            if let out = Core.process(state: rustState, settings: settings, snapshotJSON: data, now: now) {
                rustState = out.state
                threads = out.threads
                alerts = out.alerts
                forensics = out.forensics
                pulse = out.pulse
                xray = out.xray
                health = out.health
                observerActive = out.observer.active
                lastSync = .now
                statusText = "Live · \(threads.filter(\.isActive).count) active"
                if let note = out.notification {
                    await deliver(note)
                }
            }
        } catch {
            statusText = "Offline: \(error.localizedDescription)"
        }
    }

    func toggleObserver(durationMinutes: Int = 5) async {
        guard let base = normalizedBaseURL() else { return }
        let path = observerActive ? "/api/v1/observer/stop" : "/api/v1/observer/start"
        var req = URLRequest(url: base.appending(path: path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !pairingToken.isEmpty {
            req.setValue("Bearer \(pairingToken)", forHTTPHeaderField: "Authorization")
        }
        if !observerActive {
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["duration_minutes": durationMinutes])
        }
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }

    func setWatch(provider: String, threadId: String, watched: Bool) async {
        guard let base = normalizedBaseURL() else { return }
        var req = URLRequest(url: base.appending(path: "/api/v1/threads/\(provider)/\(threadId)/watch"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !pairingToken.isEmpty { req.setValue("Bearer \(pairingToken)", forHTTPHeaderField: "Authorization") }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["watched": watched])
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }

    func setMute(provider: String, threadId: String, muted: Bool) async {
        guard let base = normalizedBaseURL() else { return }
        var req = URLRequest(url: base.appending(path: "/api/v1/threads/\(provider)/\(threadId)/mute"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !pairingToken.isEmpty { req.setValue("Bearer \(pairingToken)", forHTTPHeaderField: "Authorization") }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["muted": muted])
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }

    private func deliver(_ note: Core.NotificationPayload) async {
        let content = UNMutableNotificationContent()
        content.title = note.title
        content.body = "\(note.body)\n\(note.footer)"
        content.threadIdentifier = note.tag
        if settings.sound { content.sound = .default }
        let req = UNNotificationRequest(identifier: note.tag, content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(req)
    }

    private func normalizedBaseURL() -> URL? {
        URL(string: hostURL.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    nonisolated static func scheduleNextRefresh() {
        let req = BGAppRefreshTaskRequest(identifier: taskID)
        req.earliestBeginDate = .now.addingTimeInterval(15 * 60)
        try? BGTaskScheduler.shared.submit(req)
    }
}
