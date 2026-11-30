// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "BaselineProbe",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "BaselineProbe", targets: ["BaselineProbe"])
    ],
    targets: [
        .executableTarget(
            name: "BaselineProbe",
            swiftSettings: [
                .strictMemorySafety(),
                .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            ]
        )
    ]
)
