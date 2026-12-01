// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "sshvault-se",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "sshvault-se", targets: ["sshvault-se"]),
    ],
    targets: [
        // Hardware-independent core: ECIES unwrapping, file storage. Testable without Secure Enclave.
        .target(name: "SECore"),
        .executableTarget(name: "sshvault-se", dependencies: ["SECore"]),
        .testTarget(name: "SECoreTests", dependencies: ["SECore"]),
    ],
    swiftLanguageModes: [.v5]
)
