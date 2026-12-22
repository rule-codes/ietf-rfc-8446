extension IETF.RFC.`8446`.Extension.SupportedGroups {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)

        case invalidGroupCount(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Extension.SupportedGroups.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS supported_groups truncated"

        case .trailingData(let remaining):
            return "TLS supported_groups has \(remaining) trailing bytes"

        case .invalidGroupCount(let count):
            return "TLS supported_groups group count invalid: \(count) (expected 1...32766)"
        }
    }
}

extension IETF.RFC.`8446`.Extension.SupportedGroups.Error: Swift.Hashable {}
