// swift-tools-version:6.0
import PackageDescription

// sshvault.app: SwiftUI main window and menu bar extra (DESIGN.md, M6). Built with the
// Command Line Tools; app/build.sh assembles and signs the bundle.
let package = Package(
    name: "sshvault-app",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "SSHVaultApp"),
    ],
    swiftLanguageModes: [.v5]
)
