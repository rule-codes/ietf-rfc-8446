extension IETF.RFC.`8446`.Handshake {

    @frozen public struct MessageType: RawRepresentable, Sendable, Hashable, Codable {
        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }

        init(__unchecked: Void, rawValue: UInt8) {
            self.rawValue = rawValue
        }
    }
}

extension IETF.RFC.`8446`.Handshake.MessageType {
    public static let clientHello = Self(__unchecked: (), rawValue: 1)

    public static let serverHello = Self(__unchecked: (), rawValue: 2)

    public static let newSessionTicket = Self(__unchecked: (), rawValue: 4)

    public static let endOfEarlyData = Self(__unchecked: (), rawValue: 5)

    public static let encryptedExtensions = Self(__unchecked: (), rawValue: 8)

    public static let certificate = Self(__unchecked: (), rawValue: 11)

    public static let certificateRequest = Self(__unchecked: (), rawValue: 13)

    public static let certificateVerify = Self(__unchecked: (), rawValue: 15)

    public static let finished = Self(__unchecked: (), rawValue: 20)

    public static let keyUpdate = Self(__unchecked: (), rawValue: 24)

    public static let messageHash = Self(__unchecked: (), rawValue: 254)
}

extension IETF.RFC.`8446`.Handshake.MessageType: CustomStringConvertible {
    public var description: String {
        switch rawValue {
        case 1: return "client_hello"
        case 2: return "server_hello"
        case 4: return "new_session_ticket"
        case 5: return "end_of_early_data"
        case 8: return "encrypted_extensions"
        case 11: return "certificate"
        case 13: return "certificate_request"
        case 15: return "certificate_verify"
        case 20: return "finished"
        case 24: return "key_update"
        case 254: return "message_hash"
        default: return "handshake(\(rawValue))"
        }
    }
}

extension IETF.RFC.`8446`.Handshake.MessageType {
    var byte: Byte { Byte(rawValue) }
}
