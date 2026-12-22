extension IETF.RFC.`8446`.Record.Protection {

    @frozen public enum Error: Swift::Error, Equatable {

        case writeIVTooShort(_ count: Int)

        case ciphertextTooLarge(_ size: Int)
    }
}

extension IETF.RFC.`8446`.Record.Protection.Error: CustomStringConvertible {
    public var description: String {
        var text = String()
        text.reserveCapacity(96)
        switch self {
        case .writeIVTooShort(let count):
            text += "TLS write IV too short: "
            text += String(count)
            text += " bytes (min 8)"

        case .ciphertextTooLarge(let size):
            text += "TLS encrypted record length invalid: "
            text += String(size)
            text += " bytes (max 16640)"
        }
        return text
    }
}

extension IETF.RFC.`8446`.Record.Protection.Error: Swift.Hashable {}
