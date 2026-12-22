extension IETF.RFC.`8446`.Extension.SignatureAlgorithms {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)

        case invalidAlgorithmCount(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS signature_algorithms truncated"

        case .trailingData(let remaining):
            return "TLS signature_algorithms has \(remaining) trailing bytes"

        case .invalidAlgorithmCount(let count):
            return "TLS signature_algorithms algorithm count invalid: \(count) (expected 1...32766)"
        }
    }
}

extension IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error: Swift.Hashable {}
