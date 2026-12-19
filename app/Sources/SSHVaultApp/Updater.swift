import Foundation
import Observation
import os
#if canImport(Sparkle)
import Sparkle
#endif

// Self-updates of the app with Sparkle 2 (DESIGN.md, "Self-updates with Sparkle"): the appcast on
// the latest GitHub release, checked once a day unless switched off, and "Check for Updates…".
// The feed and every update must carry an EdDSA signature by sshvault's own Sparkle key
// (SUPublicEDKey), checked before anything is unpacked; the new bundle's code signature must be
// valid. Sparkle does not insist on our team: a bundle signed by anyone else would lose the
// keychain item and the helper (DESIGN.md, threat model).
//
// app/build.sh writes SUPublicEDKey only into Developer ID builds: development builds (Apple
// Development, ad hoc) and builds without a key leave the updater off, so Sparkle never replaces
// build/sshvault.app with a release.
//
// Without Sparkle (app/l10n/check.sh compiles the sources without the package) the updater is a
// stub that is never available.

@MainActor
@Observable
final class Updater {
    static let shared = Updater()

    /// Whether this build can update itself at all.
    let isAvailable: Bool
    /// False while a check or an update is under way.
    private(set) var canCheck = false

    #if canImport(Sparkle)
    @ObservationIgnored private let controller: SPUStandardUpdaterController
    @ObservationIgnored private var observation: NSKeyValueObservation?
    #endif

    private init() {
        let key = Bundle.main.object(forInfoDictionaryKey: "SUPublicEDKey") as? String ?? ""
        #if canImport(Sparkle)
        isAvailable = !key.isEmpty
        controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: nil, userDriverDelegate: nil)
        guard isAvailable else {
            Logger(subsystem: "me.raddatz.sshvault", category: "updates")
                .info("updates off: no SUPublicEDKey in this build")
            return
        }
        controller.startUpdater()
        canCheck = controller.updater.canCheckForUpdates
        observation = controller.updater.observe(\.canCheckForUpdates, options: [.new]) { [weak self] updater, _ in
            let can = updater.canCheckForUpdates
            Task { @MainActor in self?.canCheck = can }
        }
        #else
        _ = key
        isAvailable = false
        #endif
    }

    func checkForUpdates() {
        #if canImport(Sparkle)
        guard isAvailable else { return }
        controller.checkForUpdates(nil)
        #endif
    }

    /// The daily check, a Sparkle setting (Sparkle keeps it in the user defaults).
    var checksAutomatically: Bool {
        get {
            access(keyPath: \.checksAutomatically)
            #if canImport(Sparkle)
            return controller.updater.automaticallyChecksForUpdates
            #else
            return false
            #endif
        }
        set {
            withMutation(keyPath: \.checksAutomatically) {
                #if canImport(Sparkle)
                controller.updater.automaticallyChecksForUpdates = newValue
                #endif
            }
        }
    }

    var lastCheck: Date? {
        #if canImport(Sparkle)
        return controller.updater.lastUpdateCheckDate
        #else
        return nil
        #endif
    }

    /// The app's version for the settings (CFBundleShortVersionString).
    var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }
}
