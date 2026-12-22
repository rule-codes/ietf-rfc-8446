extension IETF.RFC.`8446`.Extension.Padding {

    @frozen public enum Error: Swift::Error, Equatable {

        case invalidPaddingLength(_ count: Int)

        case nonZeroByte(_ offset: Int)
    }
}

extension IETF.RFC.`8446`.Extension.Padding.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .invalidPaddingLength(let count):
            return "TLS padding length invalid: \(count) bytes (expected 0...65535)"

        case .nonZeroByte(let offset):
            return "TLS padding has a non-zero byte at offset \(offset) (expected all zeros)"
        }
    }
}

extension IETF.RFC.`8446`.Extension.Padding.Error: Swift.Hashable {}
