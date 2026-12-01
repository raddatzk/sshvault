import Foundation
import Observation

// Runs an interactive CLI command with --steps (pair, pair approve, rebind, recovery setup,
// recover, rotate) and exposes its steps to a sheet. Answers go to the CLI's stdin; the views
// decide what to show for each step kind, in the app's language.

struct CLIStep: Decodable, Equatable {
    var step: String
    var kind: String?
    var value: String?
    var text: String?
}

@MainActor @Observable
final class StepSession {
    enum State: Equatable {
        case running
        case finished(String)   // value of the "done" step (e.g. a fingerprint)
        case failed(String)     // the CLI's error message
        case cancelled
    }

    private(set) var shown: [String: String] = [:]  // kind → value of show/show-secret steps
    private(set) var pending: CLIStep?              // confirm or secret waiting for an answer
    private(set) var waiting = false                // the CLI said it waits (for the other Mac, Argon2id)
    private(set) var state: State = .running

    private var process: Process?
    private var input: FileHandle?
    private var errorTask: Task<Data, Never>?
    private var doneValue = ""
    private let args: [String]
    private var started = false

    /// Does not start anything: SwiftUI may create and drop instances while building views
    /// (@State's initial value). The sheet calls start() from .task.
    init(_ args: [String]) { self.args = args }

    func start() {
        guard !started else { return }
        started = true
        let p = Process()
        p.executableURL = AppModel.cli
        // --steps before a "--" (after it, everything is positional).
        var a = args
        a.insert("--steps", at: a.firstIndex(of: "--") ?? a.endIndex)
        p.arguments = a
        let out = Pipe(), err = Pipe(), inp = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = inp
        process = p
        input = inp.fileHandleForWriting
        do {
            try p.run()
        } catch {
            state = .failed(error.localizedDescription)
            return
        }
        errorTask = Task.detached { err.fileHandleForReading.readDataToEndOfFile() }
        Task { [weak self] in
            do {
                for try await line in out.fileHandleForReading.bytes.lines {
                    guard let step = try? JSONDecoder().decode(CLIStep.self, from: Data(line.utf8)) else { continue }
                    self?.receive(step)
                }
            } catch {}
            await self?.finish()
        }
    }

    private func receive(_ s: CLIStep) {
        switch s.step {
        case "show", "show-secret":
            if let kind = s.kind { shown[kind] = s.value ?? "" }
            waiting = false
        case "confirm", "secret":
            pending = s
            waiting = false
        case "waiting":
            waiting = true
        case "done":
            doneValue = s.value ?? ""
            waiting = false
        default:
            break
        }
    }

    private func finish() async {
        let p = process
        await Task.detached { p?.waitUntilExit() }.value
        let errorText = await errorTask?.value ?? Data()
        pending = nil
        waiting = false
        if state == .cancelled { return }
        if p?.terminationStatus == 0 {
            state = .finished(doneValue)
        } else {
            let msg = String(decoding: errorText, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            state = .failed(msg.split(separator: "\n").last.map(String.init) ?? String(localized: "The command failed."))
        }
    }

    /// Answers the pending step; secrets are not kept.
    func answer(_ text: String) {
        guard pending != nil else { return }
        pending = nil
        input?.write(Data((text + "\n").utf8))
    }

    func confirm(_ yes: Bool) { answer(yes ? "yes" : "no") }

    /// Stops the command (e.g. a pairing that should not wait any longer). The CLI cleans up
    /// on SIGTERM (a pending pairing request is removed).
    func cancel() {
        guard state == .running else { return }
        state = .cancelled
        process?.terminate()
    }

    var isRunning: Bool { state == .running }
}
