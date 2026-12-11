extension IETF.RFC.`8446`.Record {

    @frozen public enum Error: Swift::Error, Sendable, Equatable {

        case fragmentTooLarge(_ size: Int)

        case truncated(_ size: Int)
    }
}

extension IETF.RFC.`8446`.Record.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .fragmentTooLarge(let size):
            return
                "TLS record fragment too large: \(size) bytes (max \(IETF.RFC.`8446`.Record.Limits.maxPlaintextLength))"

        case .truncated(let size):
            return "TLS record truncated: \(size) bytes"
        }
    }
}
