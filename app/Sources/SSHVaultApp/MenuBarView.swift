import ServiceManagement
import SwiftUI

/// The menu bar popover (DESIGN.md, "Menu bar and settings"): the agent's switch, what can sign
/// without asking right now, the last logins, and the way into the window and Settings. A right
/// click on the icon opens a plain menu.
struct MenuBarView: View {
    let model: AppModel
    let openMain: () -> Void
    let openSettings: () -> Void

    private var active: [ActiveApproval] { model.agent.state?.active ?? [] }
    /// Only logins; exports, confirmed rules and the like are in the activity.
    private var recent: [LogLine] {
        Array(model.log.lazy.map(\.line).filter { ["signed", "denied"].contains($0.result) }.prefix(3))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            MenuBarHeader(name: "sshvault", status: model.agentStatusText, isOn: model.agent.state != nil) {
                Image(systemName: model.agent.symbol).font(.title2)
            } control: {
                control
            }

            hints

            if !active.isEmpty {
                MenuBarCard {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Active approvals").font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            Button("End All") { model.lockNow() }
                                .controlSize(.small)
                                .help("Drop approvals and the vault key, like a screen lock")
                        }
                        ForEach(active.prefix(3)) { approvalRow($0) }
                        if active.count > 3 { Text("\(active.count - 3) more").font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }
            if !recent.isEmpty {
                MenuBarCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Recent").font(.caption).foregroundStyle(.secondary)
                        ForEach(Array(recent.enumerated()), id: \.offset) { recentRow($0.element) }
                    }
                }
            }

            MenuBarFooter(settingsLabel: String(localized: "Settings"),
                          quitLabel: String(localized: "Quit the app; the agent keeps running"),
                          openSettings: openSettings) {
                Button("Open sshvault…", action: openMain)
            }
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.contentWidth + 2 * MenuBarMetrics.padding)
    }

    @ViewBuilder private var control: some View {
        switch model.agentSwitch {
        case .needsSetup:
            Button("Set Up…", action: openMain)
        case .needsApproval:
            Button("Allow…") { SMAppService.openSystemSettingsLoginItems() }
        case .foreign:
            Toggle("Agent", isOn: .constant(true)).toggleStyle(.switch).labelsHidden().disabled(true)
        case .on, .off:
            Toggle("Agent", isOn: Binding(get: { model.agentSwitch == .on }, set: { model.setAgentAtLogin($0) }))
                .toggleStyle(.switch).labelsHidden()
        }
    }

    /// What needs attention. Without any of it the popover shows nothing here.
    @ViewBuilder private var hints: some View {
        if let error = model.actionError {
            hint(error) { Button("OK") { model.actionError = nil } }
        }
        if model.agentSwitch == .foreign {
            hint(String(localized: "Another sshvault agent is running, started outside this app.")) {
                Button("Details…", action: openSettings)
            }
        } else if model.agentSwitch == .on, model.agent == .notRunning {
            hint(String(localized: "The agent is switched on but does not answer.")) {
                Button("Restart Agent") { model.restartAgent() }
            }
        } else if model.agentOutdated {
            hint(String(localized: "The running agent is from another version than this app.")) {
                Button("Restart Agent") { model.restartAgent() }
            }
        }
        if model.agent.state?.safeMode == true {
            hint(String(localized: "Lock watcher not running: nothing is remembered")) { EmptyView() }
        }
    }

    private func hint(_ text: String, @ViewBuilder button: () -> some View) -> some View {
        MenuBarCard {
            VStack(alignment: .leading, spacing: 8) {
                Label { Text(verbatim: text).fixedSize(horizontal: false, vertical: true) } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                .font(.callout)
                button().controlSize(.small)
            }
        }
    }

    private func approvalRow(_ a: ActiveApproval) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: toolName(a.allow)).lineLimit(1).truncationMode(.middle)
                Text(verbatim: target(a)).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            // The full paths, which the approval is bound to.
            .help(Text(verbatim: [a.allow.program, a.allow.app].compactMap { $0 }.joined(separator: "\n")))
            Spacer(minLength: 4)
            Group {
                if a.untilLock == true {
                    Image(systemName: "lock.display").help("Until the screen locks")
                        .accessibilityLabel("Until the screen locks")
                } else if let end = a.until.flatMap(parseTime) {
                    Text("until \(end.formatted(date: .omitted, time: .shortened))").monospacedDigit()
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
    }

    /// "git – iTerm": names only, the row is narrow.
    private func toolName(_ c: Criteria) -> String {
        let names = [c.program, c.app].compactMap { $0 }.map { path in
            let name = (path as NSString).lastPathComponent
            return name.hasSuffix(".app") ? String(name.dropLast(4)) : name
        }
        return names.isEmpty ? String(localized: "any program") : names.joined(separator: " – ")
    }

    private func target(_ a: ActiveApproval) -> String {
        let host = a.allow.host.map { host in a.user.map { "\($0)@\(host)" } ?? host }
        return [a.allow.key, host].compactMap { $0 }.joined(separator: " · ")
    }

    private func recentRow(_ l: LogLine) -> some View {
        let host = hostText(l)
        return HStack(spacing: 8) {
            Image(systemName: resultSymbol(l.result))
                .foregroundStyle(l.result == "signed" ? AnyShapeStyle(.secondary) : AnyShapeStyle(.orange))
                .accessibilityLabel(resultTitle(l.result))
            Text(verbatim: host.isEmpty ? l.key : host).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 4)
            Text(verbatim: shortTime(l.time)).font(.caption).foregroundStyle(.secondary).monospacedDigit()
        }
        .font(.callout)
        .help(Text(verbatim: "\(l.key) → \(host.isEmpty ? "?" : host) (\(resultTitle(l.result)))"))
    }

    /// Today only the time, otherwise only the day: the row is narrow.
    private func shortTime(_ s: String) -> String {
        guard let d = parseTime(s) else { return s }
        return Calendar.current.isDateInToday(d) ? d.formatted(date: .omitted, time: .shortened)
            : d.formatted(.dateTime.day().month(.abbreviated))
    }
}

/// What the switch at the top stands for. It is the agent's login item: on starts the agent now
/// and at every login, off stops it for good (SSH logins through sshvault then fail).
enum AgentSwitch: Equatable {
    case needsSetup     // this Mac has no vault yet
    case needsApproval  // macOS waits for the user under Login Items
    case foreign        // an agent this app did not start and cannot stop
    case on, off
}

extension AppModel {
    var agentSwitch: AgentSwitch {
        if status?.bound == false { return .needsSetup }
        if foreignAgentPath != nil { return .foreign }
        switch agentAtLogin {
        case .enabled: return .on
        case .requiresApproval: return .needsApproval
        default: return .off
        }
    }

    /// The line under the name.
    var agentStatusText: String {
        switch agentSwitch {
        case .needsSetup: return String(localized: "Not set up on this Mac")
        case .needsApproval: return String(localized: "Needs your OK under Login Items")
        case .off where agent.state == nil: return String(localized: "Off · SSH logins through sshvault fail")
        case .on, .off, .foreign:
            return agent.state == nil ? agent.title : String(localized: "On · \(agent.title)")
        }
    }
}
