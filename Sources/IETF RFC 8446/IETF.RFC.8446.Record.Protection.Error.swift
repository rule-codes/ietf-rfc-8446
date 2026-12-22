extension IETF.RFC.`8446`.Record.Protection {

    @frozen public enum Error: Swift::Error, Equatable {

        case writeIVTooShort(_ count: Int)

        case ciphertextTooLarge(_ size: Int)
    }
}

extension IETF.RFC.`8446`.Record.Protection.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .writeIVTooShort(let count):
            return "TLS write IV too short: \(count) bytes (min 8)"

        case .ciphertextTooLarge(let size):
            return "TLS encrypted record length invalid: \(size) bytes (max 16640)"
        }
    }
}

extension IETF.RFC.`8446`.Record.Protection.Error: Swift.Hashable {}
