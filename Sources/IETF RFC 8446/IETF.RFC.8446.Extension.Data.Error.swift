extension IETF.RFC.`8446`.Extension.Data {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)

        case dataTooLong(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Extension.Data.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS extension truncated"

        case .trailingData(let remaining):
            return "TLS extension has \(remaining) trailing bytes"

        case .dataTooLong(let count):
            return "TLS extension_data too long: \(count) bytes (max 65535)"
        }
    }
}

extension IETF.RFC.`8446`.Extension.Data.Error: Swift.Hashable {}
