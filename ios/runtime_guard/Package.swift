// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "runtime_guard",
    platforms: [
        .iOS("13.0")
    ],
    products: [
        .library(name: "runtime-guard", targets: ["runtime_guard"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "runtime_guard",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ],
            resources: [
                .process("PrivacyInfo.xcprivacy")
            ]
        )
    ]
)
