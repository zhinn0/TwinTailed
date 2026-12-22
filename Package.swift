// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TwinTailed",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "TwinTailedCore", targets: ["TwinTailedCore"]),
        .executable(name: "twintailed", targets: ["twintailed"])
    ],
    targets: [
        .target(
            name: "TwinTailedCore",
            dependencies: [],
            linkerSettings: [
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("IOKit"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "twintailed",
            dependencies: ["TwinTailedCore"]
        ),
        .testTarget(
            name: "TwinTailedTests",
            dependencies: ["TwinTailedCore"]
        )
    ]
)
