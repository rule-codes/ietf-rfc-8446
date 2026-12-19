public import Binary

extension IETF.RFC.`8446`.Handshake.ServerHello {
    @frozen public enum Downgrade: Sendable, Hashable, CaseIterable {
        case tls1_2
        case tls1_1
    }
}

extension IETF.RFC.`8446`.Handshake.ServerHello.Downgrade {
    public var bytes: [Byte] {
        let last: UInt8 =
            switch self {
            case .tls1_2: 0x01
            case .tls1_1: 0x00
            }
        let octets: [UInt8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, last]
        return octets.map { Byte($0) }
    }

    public init?(random: [Byte]) {
        guard random.count >= 8 else { return nil }
        let tail = Array(random.suffix(8))
        guard let mark = Self.allCases.first(where: { $0.bytes == tail }) else { return nil }
        self = mark
    }
}

extension IETF.RFC.`8446`.Handshake.ServerHello {
    public var downgrade: Downgrade? {
        Downgrade(random: random)
    }
}
