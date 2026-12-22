extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)

        case invalidModeCount(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS psk_key_exchange_modes truncated"

        case .trailingData(let remaining):
            return "TLS psk_key_exchange_modes has \(remaining) trailing bytes"

        case .invalidModeCount(let count):
            return "TLS psk_key_exchange_modes mode count invalid: \(count) (expected 1...255)"
        }
    }
}

extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error: Swift.Hashable {}
