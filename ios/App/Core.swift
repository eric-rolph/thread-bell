import Foundation

/// Swift wrapper around the shared `thread-bell-bridge` Rust core.
enum Core {
    struct Settings: Codable, Equatable {
        var claude = true
        var codex = true
        var antigravity = true
        var sound = false
        var alertOnStuck = true
        var alertOnSuspectStall = false
        var alertOnRateLimit = true
        var alertOnError = true
        var alertOnComplete = true
        var alertOnTracker = true
        var enableGlobalPulse = true
        var alertOnGlobalDegradation = true
        var alertOnInterference = true
        var thinkingWarnSecs = 90
        var thinkingStuckSecs = 180
        var toolWarnSecs = 180
        var toolStuckSecs = 360
        var minCompleteAlertSecs = 60
        var autoSelectNewChats = true
        var lanSyncEnabled = false
        var alertWebhookUrl: String?
    }

    struct NotificationPayload: Decodable {
        var title: String
        var body: String
        var footer: String
        var url: String?
        var tag: String
    }

    struct MetadataRow: Decodable, Identifiable {
        var key: String
        var value: String
        var valueType: String
        var count: Int?
        var category: String
        var id: String { "\(category)-\(key)-\(value)" }
    }

    struct ResponseRecord: Decodable, Identifiable {
        var id: String
        var provider: String
        var threadId: String
        var responseModel: String?
        var requestModel: String?
        var statusBadge: String
        var matchedBy: String
        var timestamp: String
        var anomalies: [String]?
        var rows: [MetadataRow]
    }

    struct StuckDiagnosis: Decodable {
        var category: String
        var summary: String
        var detail: String
        var blockerThreadId: String?
    }

    struct ThreadItem: Decodable, Identifiable {
        var provider: String
        var threadId: String
        var shortId: String
        var title: String
        var model: String?
        var phase: String
        var phaseDetail: String
        var verdict: String?
        var verdictLevel: String?
        var stuckDiagnosis: StuckDiagnosis?
        var watched: Bool?
        var muted: Bool?
        var totalCacheSavingsUsd: Double?
        var isActive: Bool
        var lastEventAt: String
        var tokensUsed: Int?
        var contextLimit: Int?
        var capturedCount: Int
        var recentResponses: [ResponseRecord]
        var id: String { "\(provider):\(threadId)" }
    }

    struct AlertEvidence: Decodable {
        var rule: String
        var measured: String
        var threshold: String?
        var source: String
        var snippet: String
        var referenceUrl: String?
        var recommendedAction: String
    }

    struct HealthSummary: Decodable {
        var score: Int
        var status: String
        var headline: String
        var reasons: [String]
    }

    struct AlertItem: Decodable, Identifiable {
        var id: String
        var provider: String
        var kind: String
        var threadId: String
        var title: String
        var detail: String
        var timestamp: String
        var acknowledged: Bool
        var isSynthetic: Bool?
        var evidence: AlertEvidence?
    }

    struct ObserverState: Decodable {
        var active: Bool
        var durationMinutes: Int?
        var capturedCount: Int
        var filterErrors: Int
    }

    struct ForensicAuditSummary: Decodable {
        var optOutsSet: Int?
        var optOutsTotal: Int?
        var activeTrackersCount: Int?
        var totalBeacons: Int?
        var umberFinchClean: Bool?
        var persistentIdsFound: Int?
    }

    struct GlobalPulseSummary: Decodable {
        var enabled: Bool?
        var elevatedCount: Int?
        var spikeCount: Int?
    }

    struct XraySummary: Decodable {
        var totalHiddenTokens: Int?
        var interferenceCount: Int?
        var tokenBurnThreads: Int?
    }

    struct Output: Decodable {
        var state: String
        var notification: NotificationPayload?
        var observer: ObserverState
        var threads: [ThreadItem]
        var alerts: [AlertItem]
        var forensics: ForensicAuditSummary?
        var pulse: GlobalPulseSummary?
        var xray: XraySummary?
        var health: HealthSummary?
    }

    static func process(state: String?, settings: Settings, snapshotJSON: Data, now: Int) -> Output? {
        guard let snapObj = try? JSONSerialization.jsonObject(with: snapshotJSON) else { return nil }
        let enc = JSONEncoder()
        enc.keyEncodingStrategy = .convertToSnakeCase
        guard let setData = try? enc.encode(settings),
              let setObj = try? JSONSerialization.jsonObject(with: setData)
        else { return nil }

        let body: [String: Any] = [
            "state": state as Any? ?? NSNull(),
            "settings": setObj,
            "snapshot": snapObj,
            "now": now,
        ]
        guard let payload = try? JSONSerialization.data(withJSONObject: body),
              let cStr = String(data: payload, encoding: .utf8),
              let raw = thread_bell_process(cStr)
        else { return nil }
        defer { thread_bell_free(raw) }
        let outStr = String(cString: raw)
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        return try? dec.decode(Output.self, from: Data(outStr.utf8))
    }
}
