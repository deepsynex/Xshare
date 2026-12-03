// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "XShareCoreKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "XShareCoreKit", targets: ["XShareCoreKit"]),
    ],
    targets: [
        .systemLibrary(
            name: "CXShareCore",
            path: "Sources/CXShareCore"
        ),
        .target(
            name: "XShareCoreKit",
            dependencies: ["CXShareCore"],
            path: "Sources/XShareCoreKit"
        ),
    ]
)
