extension IETF.RFC.`8446`.Handshake.EndOfEarlyData {

    @frozen public enum Error: Swift::Error, Equatable {

        case trailingData(_ remaining: Int)
    }
}

extension IETF.RFC.`8446`.Handshake.EndOfEarlyData.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .trailingData(let remaining):
            return "TLS EndOfEarlyData has \(remaining) trailing bytes (body must be empty)"
        }
    }
}

extension IETF.RFC.`8446`.Handshake.EndOfEarlyData.Error: Swift.Hashable {}
