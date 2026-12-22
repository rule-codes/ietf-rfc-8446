extension IETF.RFC.`8446`.Record {

    @frozen public enum Error: Swift::Error, Equatable {

        case fragmentTooLarge(_ size: Int)

        case truncated(_ size: Int)
    }
}

extension IETF.RFC.`8446`.Record.Error: CustomStringConvertible {
    public var description: String {
        var text = ""
        text.reserveCapacity(64)
        switch self {
        case .fragmentTooLarge(let size):
            text += "TLS record fragment too large: "
            text += String(size)
            text += " bytes (max "
            text += String(IETF.RFC.`8446`.Record.Limits.maxPlaintextLength)
            text += ")"

        case .truncated(let size):
            text += "TLS record truncated: "
            text += String(size)
            text += " bytes"
        }
        return text
    }
}

extension IETF.RFC.`8446`.Record.Error: Swift.Hashable {}
