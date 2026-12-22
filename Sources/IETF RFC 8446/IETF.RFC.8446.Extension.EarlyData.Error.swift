extension IETF.RFC.`8446`.Extension.EarlyData {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)
    }
}

extension IETF.RFC.`8446`.Extension.EarlyData.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS early_data truncated"

        case .trailingData(let remaining):
            return "TLS early_data has \(remaining) trailing bytes"
        }
    }
}

extension IETF.RFC.`8446`.Extension.EarlyData.Error: Swift.Hashable {}
