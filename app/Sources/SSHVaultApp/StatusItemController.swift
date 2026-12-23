import AppKit
import Observation
import ServiceManagement
import SwiftUI

/// The menu bar item: a left click opens the popover, a right click (or ⌃-click) a plain menu.
/// AppKit instead of MenuBarExtra, which has no right click.
@MainActor
final class StatusItemController: NSObject, NSMenuDelegate {
    private let model: AppModel
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    let popover = NSPopover()
    private lazy var settingsWindow = SettingsWindowController(model: model)

    init(model: AppModel) {
        self.model = model
        super.init()
        menu.delegate = self
        item.button?.target = self
        item.button?.action = #selector(clicked)
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        popover.behavior = .transient
        let content = NSHostingController(rootView: MenuBarView(
            model: model,
            openMain: { [weak self] in self?.openMain() },
            openSettings: { [weak self] in self?.showSettings() }))
        // The popover follows the content's height.
        content.sizingOptions = .preferredContentSize
        popover.contentViewController = content
        observeAgent()
        observeAllowRequest()
    }

    @objc private func clicked() {
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            popover.performClose(nil)
            item.menu = menu
            item.button?.performClick(nil)
            item.menu = nil
        } else if popover.isShown {
            popover.performClose(nil)
        } else {
            showPopover()
        }
    }

    func showPopover() {
        guard let button = item.button else { return }
        model.refreshServices()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    private func observeAgent() {
        withObservationTracking {
            item.button?.image = NSImage(systemSymbolName: model.agent.symbol, accessibilityDescription: "sshvault: \(model.agent.title)")
            item.button?.appearsDisabled = model.agent.state == nil
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeAgent() }
        }
    }

    /// "Customize…" in a notification: the sheet belongs to the main window, so open it.
    private func observeAllowRequest() {
        let requested = withObservationTracking { model.allowRequest != nil } onChange: { [weak self] in
            Task { @MainActor in self?.observeAllowRequest() }
        }
        if requested { MainWindow.open() }
    }

    // MARK: Right-click menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        model.refreshServices()
        menu.removeAllItems()
        menu.addItem(info(model.agentStatusText))
        menu.addItem(.separator())
        switch model.agentSwitch {
        case .needsSetup: menu.addItem(action(String(localized: "Set Up…"), #selector(openMain)))
        case .needsApproval: menu.addItem(action(String(localized: "Open Login Items"), #selector(openLoginItems)))
        case .foreign: break
        case .on, .off:
            let toggle = action(String(localized: "Agent"), #selector(toggleAgent))
            toggle.state = model.agentSwitch == .on ? .on : .off
            menu.addItem(toggle)
        }
        if model.agent.state != nil {
            menu.addItem(action(String(localized: "End All Approvals"), #selector(endApprovals)))
        }
        menu.addItem(.separator())
        menu.addItem(action(String(localized: "Open sshvault…"), #selector(openMain), key: "o"))
        menu.addItem(action(String(localized: "Settings…"), #selector(showSettings), key: ","))
        menu.addItem(.separator())
        menu.addItem(info(String(localized: "Version \(Updater.shared.version)")))
        let update = action(String(localized: "Check for Updates…"), #selector(checkForUpdates))
        // The menu enables items by their action: no action while Sparkle can't check.
        if !(Updater.shared.isAvailable && Updater.shared.canCheck) { update.action = nil }
        menu.addItem(update)
        menu.addItem(action(String(localized: "Quit"), #selector(quit), key: "q"))
    }

    private func info(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    private func action(_ title: String, _ selector: Selector, key: String = "") -> NSMenuItem {
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: key)
        item.target = self
        return item
    }

    @objc func showSettings() {
        popover.performClose(nil)
        settingsWindow.show()
    }

    @objc private func openMain() {
        popover.performClose(nil)
        MainWindow.open()
    }

    @objc private func toggleAgent() { model.setAgentAtLogin(model.agentSwitch != .on) }
    @objc private func openLoginItems() { SMAppService.openSystemSettingsLoginItems() }
    @objc private func endApprovals() { model.lockNow() }
    @objc private func checkForUpdates() { Updater.shared.checkForUpdates() }
    @objc private func quit() { NSApp.terminate(nil) }
}
