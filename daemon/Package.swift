// swift-tools-version: 6.2
import PackageDescription

let strictSettings: [SwiftSetting] = [
    .strictMemorySafety(),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "MyComputerUseDaemon",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "CuaCore", targets: ["CuaCore"]),
        .executable(name: "MyComputerUse", targets: ["MyComputerUseApp"]),
    ],
    targets: [
        .target(
            name: "CuaPeerAuthC",
            publicHeadersPath: "include",
            linkerSettings: [.linkedLibrary("bsm")]
        ),
        .target(
            name: "CuaCore",
            dependencies: ["CuaPeerAuthC"],
            swiftSettings: strictSettings
        ),
        .executableTarget(
            name: "MyComputerUseApp",
            dependencies: ["CuaCore"],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "CuaCoreTests",
            dependencies: ["CuaCore", "CuaPeerAuthC"],
            swiftSettings: strictSettings
        ),
    ]
)
