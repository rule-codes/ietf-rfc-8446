public import IETF_RFC_8446

extension IETF.RFC.`8446`.Alert.Level: Codable {}
extension IETF.RFC.`8446`.Alert.Description: Codable {}
extension IETF.RFC.`8446`.CipherSuite: Codable {}
extension IETF.RFC.`8446`.ContentType: Codable {}
extension IETF.RFC.`8446`.ExtensionType: Codable {}
extension IETF.RFC.`8446`.Extension.NamedGroup: Codable {}
extension IETF.RFC.`8446`.Extension.PskKeyExchangeMode: Codable {}
extension IETF.RFC.`8446`.Extension.SignatureScheme: Codable {}
extension IETF.RFC.`8446`.Handshake.KeyUpdate.Request: Codable {}
extension IETF.RFC.`8446`.Handshake.MessageType: Codable {}
extension IETF.RFC.`8446`.ProtocolVersion: Codable {}

extension IETF.RFC.`8446`.Alert: Codable {

    private enum CodingKeys: String, CodingKey {
        case level
        case alertDescription
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            level: try container.decode(Level.self, forKey: .level),
            description: try container.decode(Description.self, forKey: .alertDescription)
        )
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(level, forKey: .level)
        try container.encode(alertDescription, forKey: .alertDescription)
    }
}
