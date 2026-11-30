// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "FixtureApp",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "FixtureApp", targets: ["FixtureApp"])
    ],
    targets: [
        .executableTarget(
            name: "FixtureApp",
            swiftSettings: [
                .strictMemorySafety(),
                .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            ]
        )
    ]
)
