public import Binary

extension IETF.RFC.`8446`.Handshake.ServerHello {
    @frozen public enum Downgrade: Hashable, CaseIterable {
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
        return [Byte](bitPatterns: octets)
    }

    public init?(random: [Byte]) {
        guard random.dropLast().suffix(7).lazy.map({ $0.underlying }).elementsEqual("DOWNGRD".utf8) else {
            return nil
        }
        switch random.last?.underlying {
        case 0x01: self = .tls1_2
        case 0x00: self = .tls1_1
        default: return nil
        }
    }
}

extension IETF.RFC.`8446`.Handshake.ServerHello {
    public var downgrade: Downgrade? {
        Downgrade(random: random)
    }
}
