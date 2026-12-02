// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "ietf-rfc-8446",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "IETF RFC 8446", targets: ["IETF RFC 8446"]),
        .library(
            name: "IETF RFC 8446 Standard Library Integration",
            targets: ["IETF RFC 8446 Standard Library Integration"]
        ),
    ],
    traits: [
        .trait(
            name: "RFC8446StandardLibraryIntegration",
            description: "IETF RFC 8446 Standard Library Integration and the dependencies only it needs"
        )
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/ietf-rfc", branch: "main"),
        .package(
            url: "https://github.com/rule-codes/standard-library-extensions",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/binary",
            branch: "main",
            traits: ["Serializer"]
        ),
        .package(
            url: "https://github.com/rule-codes/ascii",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/byte",
            branch: "main"
        ),

        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.0"),
        .package(url: "https://github.com/rule-codes/formatter", branch: "main", traits: ["Radix"]),
    ],
    targets: [
        .target(
            name: "IETF RFC 8446",
            dependencies: [
                .product(name: "IETF RFC", package: "ietf-rfc"),
                .product(name: "Standard Library Extensions", package: "standard-library-extensions"),
                .product(name: "Binary", package: "binary"),
                .product(name: "ASCII", package: "ascii"),
                .product(name: "Formatter", package: "formatter"),
            ]
        ),
        .target(
            name: "IETF RFC 8446 Standard Library Integration",
            dependencies: [
                .target(name: "IETF RFC 8446"),
                .product(
                    name: "Byte",
                    package: "byte",
                    condition: .when(traits: ["RFC8446StandardLibraryIntegration"])
                ),
            ]
        ),
        .testTarget(
            name: "IETF RFC 8446 Tests",
            dependencies: [
                .target(name: "IETF RFC 8446"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Binary", package: "binary"),
            ]
        ),
        .testTarget(
            name: "IETF RFC 8446 Standard Library Integration Tests",
            dependencies: [
                .target(name: "IETF RFC 8446"),
                .target(name: "IETF RFC 8446 Standard Library Integration"),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
