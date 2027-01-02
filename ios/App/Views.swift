import SwiftUI
import UserNotifications

struct RootView: View {
    @Environment(TrackerClient.self) private var client
    @State private var selectedThread: Core.ThreadItem?

    var body: some View {
        TabView {
            LiveThreadsView(selectedThread: $selectedThread)
                .tabItem { Label("Live", systemImage: "waveform.path.ecg") }
            MetadataView(thread: selectedThread ?? client.threads.first)
                .tabItem { Label("Metadata", systemImage: "list.bullet.rectangle") }
            AlertsView()
                .tabItem { Label("Alerts", systemImage: "bell.badge") }
            SettingsView()
                .tabItem { Label("Settings", systemImage: "gearshape") }
        }
        .tint(Color(red: 0.055, green: 0.435, blue: 0.337))
    }
}

struct LiveThreadsView: View {
    @Environment(TrackerClient.self) private var client
    @Binding var selectedThread: Core.ThreadItem?
    @State private var filter = "all"

    var filtered: [Core.ThreadItem] {
        client.threads.filter { filter == "all" || $0.provider == filter }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Label(client.observerActive ? "Observer on" : "Observer off",
                              systemImage: client.observerActive ? "record.circle.fill" : "circle")
                            .foregroundStyle(client.observerActive ? .green : .secondary)
                        Spacer()
                        Button(client.observerActive ? "Stop" : "Start 5m") {
                            Task { await client.toggleObserver(durationMinutes: 5) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    Text(client.statusText).font(.footnote).foregroundStyle(.secondary)
                    if let h = client.health {
                        HStack {
                            Label("Health \(h.score)/100 · \(h.status.uppercased())",
                                  systemImage: h.status == "critical" ? "xmark.shield.fill" : h.status == "degraded" ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                                .font(.caption.bold())
                                .foregroundStyle(h.status == "critical" ? .red : h.status == "degraded" ? .orange : .green)
                            Spacer()
                            Text(h.headline).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    if let f = client.forensics {
                        let optSet = f.optOutsSet ?? 0
                        let optTot = f.optOutsTotal ?? 5
                        let ufClean = f.umberFinchClean ?? true
                        let beacons = f.totalBeacons ?? 0
                        HStack {
                            Label(ufClean ? "Umber Finch: CLEAN" : "Umber Finch: FOUND",
                                  systemImage: ufClean ? "checkmark.shield" : "exclamationmark.shield")
                                .font(.caption.bold())
                                .foregroundStyle(ufClean ? .green : .red)
                            Spacer()
                            Text("Opt-outs \(optSet)/\(optTot) · \(beacons) beacons")
                                .font(.caption.monospaced())
                                .foregroundStyle(optSet < optTot ? .orange : .secondary)
                        }
                    }
                    if let p = client.pulse, p.enabled != false {
                        let elev = p.elevatedCount ?? 0
                        let spikes = p.spikeCount ?? 0
                        HStack {
                            Label(
                                spikes > 0 ? "Global Pulse: \(spikes) spike(s)" : elev > 0 ? "Global Pulse: \(elev) elevated" : "Global Pulse: All calm",
                                systemImage: spikes > 0 ? "exclamationmark.triangle.fill" : elev > 0 ? "waveform.path.ecg" : "checkmark.circle"
                            )
                            .font(.caption.bold())
                            .foregroundStyle(spikes > 0 ? .red : elev > 0 ? .orange : .green)
                            Spacer()
                            Text("NerfCheck")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let x = client.xray, (x.totalHiddenTokens ?? 0) > 0 || (x.interferenceCount ?? 0) > 0 {
                        let hidK = (x.totalHiddenTokens ?? 0) / 1000
                        let intCnt = x.interferenceCount ?? 0
                        HStack {
                            Label("Hidden Context: ~\(hidK)k tok", systemImage: intCnt > 0 ? "diamond.fill" : "eye")
                                .font(.caption.bold())
                                .foregroundStyle(intCnt > 0 ? .yellow : .purple)
                            Spacer()
                            Text("\(intCnt) interference")
                                .font(.caption.monospaced())
                                .foregroundStyle(intCnt > 0 ? .orange : .secondary)
                        }
                    }
                }
                Section {
                    Picker("Provider", selection: $filter) {
                        Text("All").tag("all")
                        Text("Codex").tag("codex")
                        Text("Claude").tag("claude")
                        Text("Antigravity").tag("antigravity")
                    }
                    .pickerStyle(.segmented)
                }
                Section("Threads") {
                    if filtered.isEmpty {
                        ContentUnavailableView("No threads yet", systemImage: "tray",
                                               description: Text("Pair with your Windows or Mac Thread Bell host in Settings."))
                    } else {
                        ForEach(filtered) { t in
                            Button {
                                selectedThread = t
                            } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(t.provider.uppercased()).font(.caption2.bold()).foregroundStyle(.secondary)
                                        Spacer()
                                        Text(t.phase.replacingOccurrences(of: "_", with: " ").capitalized)
                                            .font(.caption.bold())
                                            .foregroundStyle(t.phase == "stuck" ? .red : (t.isActive ? .blue : .green))
                                    }
                                    Text(t.model ?? t.provider).font(.headline)
                                    if let verdict = t.verdict, !verdict.isEmpty {
                                        Text(verdict).font(.caption2.bold())
                                            .foregroundStyle(t.verdictLevel == "stuck" ? .red : .secondary)
                                    }
                                    if let diag = t.stuckDiagnosis {
                                        Text(diag.summary).font(.caption).foregroundStyle(.orange)
                                    }
                                    Text(t.title).font(.subheadline).lineLimit(1)
                                    Text("\(t.shortId) · \(t.capturedCount) captured").font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                            }
                            .buttonStyle(.plain)
                            .swipeActions(edge: .trailing) {
                                Button(t.muted == true ? "Unmute" : "Mute") {
                                    Task { await client.setMute(provider: t.provider, threadId: t.threadId, muted: t.muted != true) }
                                }
                                .tint(.orange)
                            }
                            .swipeActions(edge: .leading) {
                                Button(t.watched == true ? "Unwatch" : "Watch") {
                                    Task { await client.setWatch(provider: t.provider, threadId: t.threadId, watched: t.watched != true) }
                                }
                                .tint(.green)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Thread Bell")
            .refreshable { await client.refresh() }
            .task {
                await client.refresh()
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(5))
                    await client.refresh()
                }
            }
        }
    }
}

struct MetadataView: View {
    let thread: Core.ThreadItem?

    var body: some View {
        NavigationStack {
            List {
                if let t = thread {
                    Section(t.title) {
                        Text("Thread \(t.threadId)").font(.caption.monospaced())
                        if let m = t.model { Text("Model: \(m)").font(.subheadline) }
                    }
                    ForEach(t.recentResponses) { resp in
                        Section("\(resp.responseModel ?? resp.requestModel ?? resp.provider) · \(resp.statusBadge)") {
                            ForEach(resp.rows) { row in
                                HStack(alignment: .top) {
                                    Text(row.key).font(.caption.monospaced()).foregroundStyle(.secondary)
                                    Spacer()
                                    Text(row.count.map { "\(row.value) × \($0)" } ?? row.value)
                                        .font(.caption.monospaced())
                                        .multilineTextAlignment(.trailing)
                                }
                            }
                        }
                    }
                } else {
                    ContentUnavailableView("Select a thread", systemImage: "doc.text.magnifyingglass")
                }
            }
            .navigationTitle("Metadata")
        }
    }
}

struct AlertsView: View {
    @Environment(TrackerClient.self) private var client

    var body: some View {
        NavigationStack {
            List(client.alerts) { alert in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("\(alert.provider.capitalized) · \(alert.kind.replacingOccurrences(of: "_", with: " "))")
                            .font(.headline)
                            .foregroundStyle(alert.kind == "stuck" ? .red : .primary)
                        if alert.isSynthetic == true {
                            Text("TEST").font(.caption2.bold()).padding(.horizontal, 5).padding(.vertical, 2)
                                .background(.indigo.opacity(0.15)).clipShape(Capsule())
                        }
                    }
                    Text(alert.detail).font(.subheadline)
                    if let ev = alert.evidence {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Rule: \(ev.rule)").font(.caption2.monospaced())
                            Text("Measured: \(ev.measured)").font(.caption2.monospaced())
                            Text("Source: \(ev.source)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                            Text(ev.recommendedAction).font(.caption2).foregroundStyle(.secondary)
                        }
                        .padding(6)
                        .background(.secondary.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                    Text(alert.title).font(.caption).foregroundStyle(.secondary)
                }
            }
            .overlay {
                if client.alerts.isEmpty {
                    ContentUnavailableView("No alerts yet", systemImage: "bell")
                }
            }
            .navigationTitle("Alerts")
        }
    }
}

struct SettingsView: View {
    @Environment(TrackerClient.self) private var client

    var body: some View {
        @Bindable var client = client
        NavigationStack {
            Form {
                Section("Desktop Host Pairing") {
                    TextField("http://192.168.1.50:17840", text: $client.hostURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Bearer pairing token", text: $client.pairingToken)
                    Button("Sync now") { Task { await client.refresh() } }
                }
                Section("Notifications") {
                    Button("Allow notifications") {
                        Task {
                            _ = try? await UNUserNotificationCenter.current()
                                .requestAuthorization(options: [.alert, .sound])
                        }
                    }
                    Toggle("Codex", isOn: $client.settings.codex)
                    Toggle("Claude Code", isOn: $client.settings.claude)
                    Toggle("Antigravity", isOn: $client.settings.antigravity)
                    Toggle("Stuck alerts", isOn: $client.settings.alertOnStuck)
                    Toggle("Play sound", isOn: $client.settings.sound)
                }
            }
            .navigationTitle("Settings")
        }
    }
}
