// swift-tools-version:6.0
import PackageDescription

// sshvault.app: SwiftUI main window and menu bar popover (DESIGN.md, M6). Built with the
// Command Line Tools; app/build.sh assembles and signs the bundle.
let package = Package(
    name: "sshvault-app",
    platforms: [.macOS("26.0")],
    dependencies: [
        // Self-updates of the app (DESIGN.md, "Self-updates with Sparkle"). A binary target:
        // SwiftPM puts Sparkle.framework next to the executable in .build/release, and its tools
        // (generate_appcast, generate_keys) under .build/artifacts/sparkle/Sparkle/bin.
        .package(url: "https://github.com/sparkle-project/Sparkle", from: "2.11.0"),
    ],
    targets: [
        .executableTarget(
            name: "SSHVaultApp",
            dependencies: [.product(name: "Sparkle", package: "Sparkle")],
            // app/build.sh copies Sparkle.framework to Contents/Frameworks.
            linkerSettings: [.unsafeFlags(["-Xlinker", "-rpath", "-Xlinker", "@executable_path/../Frameworks"])]
        ),
    ],
    swiftLanguageModes: [.v5]
)
