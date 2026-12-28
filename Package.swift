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
            name: "Byte",
            description: "IETF RFC 8446 Standard Library Integration, glue to byte"
        )
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/ietf-rfc", branch: "main"),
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

        .package(url: "https://github.com/rule-codes/addition", branch: "main"),
        .package(url: "https://github.com/rule-codes/cardinal", branch: "main"),
        .package(url: "https://github.com/rule-codes/cpu", branch: "main"),
        .package(url: "https://github.com/rule-codes/ietf-rfc-2104", branch: "main"),
        .package(url: "https://github.com/rule-codes/formatter", branch: "main", traits: ["Radix"]),
    ],
    targets: [
        .target(
            name: "IETF RFC 8446",
            dependencies: [
                .product(name: "IETF RFC", package: "ietf-rfc"),
                .product(name: "Addition", package: "addition"),
                .product(name: "Binary", package: "binary"),
                .product(name: "Cardinal", package: "cardinal"),
                .product(name: "CPU", package: "cpu"),
                .product(name: "ASCII", package: "ascii"),
                .product(name: "Formatter", package: "formatter"),
            ]
        ),
        .target(
            name: "IETF RFC 8446 Standard Library Integration",
            dependencies: [
                .target(name: "IETF RFC 8446"),
                .product(name: "Byte", package: "byte", condition: .when(traits: ["Byte"])),
            ]
        ),
        .testTarget(
            name: "IETF RFC 8446 Tests",
            dependencies: [
                .target(name: "IETF RFC 8446"),
                .product(name: "IETF RFC 2104", package: "ietf-rfc-2104"),
                .product(name: "Binary", package: "binary"),
                .product(name: "Cardinal", package: "cardinal"),
            ],
            exclude: ["Fixtures"]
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
