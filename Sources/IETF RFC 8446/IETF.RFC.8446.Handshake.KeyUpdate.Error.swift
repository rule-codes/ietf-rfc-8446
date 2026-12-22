extension IETF.RFC.`8446`.Handshake.KeyUpdate {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)
    }
}

extension IETF.RFC.`8446`.Handshake.KeyUpdate.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS KeyUpdate truncated"

        case .trailingData(let remaining):
            return "TLS KeyUpdate has \(remaining) trailing bytes"
        }
    }
}

extension IETF.RFC.`8446`.Handshake.KeyUpdate.Error: Swift.Hashable {}
