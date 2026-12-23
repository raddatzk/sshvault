import SwiftUI

// The frame of the menu bar popover, the same in tapboard, pilcrow, sshvault and shareparty:
// header with the status and the switch, the app's own content, up to three tiles, footer.
// This file knows nothing about pilcrow, so the other apps can take a copy. Keep it to
// macOS 26 API (the oldest system one of them supports).

enum MenuBarMetrics {
    static let contentWidth: CGFloat = 308
    static let padding: CGFloat = 16
    static let spacing: CGFloat = 14
    static let cornerRadius: CGFloat = 10
}

/// Icon, name, status line and, at the right, the main switch (or a button while something is missing).
struct MenuBarHeader<Icon: View, Control: View>: View {
    let name: String
    let status: String
    let isOn: Bool
    @ViewBuilder let icon: Icon
    @ViewBuilder let control: Control

    var body: some View {
        HStack(spacing: 10) {
            icon
                .frame(width: 26, height: 26)
                .foregroundStyle(isOn ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: name).font(.headline)
                Text(verbatim: status).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            control
        }
    }
}

/// A rounded box around a part of the popover's content.
struct MenuBarCard<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(.quaternary.opacity(0.5), in: .rect(cornerRadius: MenuBarMetrics.cornerRadius))
    }
}

/// A quick action or switch; tinted while active.
struct MenuBarTile: View {
    let title: String
    let symbol: String
    var active = false
    let action: () -> Void

    var body: some View {
        Button(action: action) { MenuBarTileLabel(title: title, symbol: symbol, active: active) }
            .buttonStyle(.plain)
    }
}

/// How a tile looks, also for a tile that opens a menu.
struct MenuBarTileLabel: View {
    let title: String
    let symbol: String
    var active = false
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        VStack(spacing: 5) {
            Image(systemName: symbol).font(.title3)
            Text(verbatim: title).font(.caption)
        }
        .frame(maxWidth: .infinity, minHeight: 54)
        .foregroundStyle(active ? AnyShapeStyle(.tint) : AnyShapeStyle(.primary))
        .background(active ? AnyShapeStyle(.tint.opacity(0.15)) : AnyShapeStyle(.quaternary.opacity(0.5)),
                    in: .rect(cornerRadius: MenuBarMetrics.cornerRadius))
        .contentShape(Rectangle())
        .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Settings and Quit at the right; at the left, apps with a main window put the button that opens it.
struct MenuBarFooter<Leading: View>: View {
    let settingsLabel: String
    let quitLabel: String
    let openSettings: () -> Void
    @ViewBuilder let leading: Leading

    var body: some View {
        VStack(spacing: MenuBarMetrics.spacing) {
            Divider()
            HStack {
                leading
                Spacer()
                Button(action: openSettings) { Image(systemName: "gearshape") }
                    .help(settingsLabel)
                    .accessibilityLabel(settingsLabel)
                Button { NSApplication.shared.terminate(nil) } label: { Image(systemName: "power") }
                    .help(quitLabel)
                    .accessibilityLabel(quitLabel)
            }
        }
    }
}
