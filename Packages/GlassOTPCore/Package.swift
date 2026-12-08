// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "GlassOTPCore",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
    ],
    products: [
        .library(
            name: "GlassOTPCore",
            targets: ["GlassOTPCore"]
        ),
        .library(
            name: "GlassOTPAgentKit",
            targets: ["GlassOTPAgentKit"]
        ),
        .executable(
            name: "glassotp-mcp",
            targets: ["glassotp-mcp"]
        ),
    ],
    targets: [
        .target(
            name: "GlassOTPCore",
            resources: [
                .process("Resources"),
            ]
        ),
        // Local agent access (macOS): Unix-socket service, rate limiting,
        // audit log and the stdio MCP bridge. No secrets, no Keychain access.
        .target(
            name: "GlassOTPAgentKit"
        ),
        .executableTarget(
            name: "glassotp-mcp",
            dependencies: ["GlassOTPAgentKit"]
        ),
        .testTarget(
            name: "GlassOTPCoreTests",
            dependencies: ["GlassOTPCore"],
            resources: [
                .copy("Fixtures"),
            ]
        ),
        .testTarget(
            name: "GlassOTPAgentKitTests",
            dependencies: ["GlassOTPAgentKit"]
        ),
    ]
)
