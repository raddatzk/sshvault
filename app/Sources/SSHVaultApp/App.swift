import SwiftUI

// sshvault.app (DESIGN.md, M6). For now: the window structure from the mockup and the M6.0
// spike checks. Real content for keys, hosts etc. follows in M6.2.

@main
struct SSHVaultApp: App {
    init() {
        // Headless spike checks for the terminal: sshvault.app/Contents/MacOS/sshvault --spike NAME
        if let i = CommandLine.arguments.firstIndex(of: "--spike"), i + 1 < CommandLine.arguments.count {
            runSpikeHeadless(CommandLine.arguments[i + 1])
        }
    }

    var body: some Scene {
        WindowGroup("sshvault", id: "main") {
            ContentView()
                .frame(minWidth: 760, minHeight: 480)
        }
        MenuBarExtra("sshvault", systemImage: "lock.shield") {
            MenuContent()
        }
    }
}

enum Area: String, CaseIterable, Identifiable {
    case keys = "Keys", hosts = "Hosts", devices = "Devices", recovery = "Recovery"
    case activity = "Activity", settings = "Settings", spike = "Spike (M6.0)"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .keys: return "key"
        case .hosts: return "server.rack"
        case .devices: return "laptopcomputer.and.iphone"
        case .recovery: return "lifepreserver"
        case .activity: return "list.bullet.rectangle"
        case .settings: return "gearshape"
        case .spike: return "testtube.2"
        }
    }
}

struct ContentView: View {
    @State private var selection: Area? = .spike

    var body: some View {
        NavigationSplitView {
            List(Area.allCases, selection: $selection) { area in
                Label(area.rawValue, systemImage: area.symbol).tag(area)
            }
            .navigationSplitViewColumnWidth(min: 160, ideal: 180)
        } detail: {
            switch selection {
            case .spike, .none:
                SpikeView()
            case .some(let area):
                ContentUnavailableView(area.rawValue, systemImage: area.symbol,
                                       description: Text("Comes with M6.2"))
            }
        }
    }
}

struct MenuContent: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text("sshvault (M6.0 spike)")
        Divider()
        Button("Open sshvault…") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Quit") { NSApp.terminate(nil) }
    }
}
