import Foundation
import IETF_RFC_8446
import IETF_RFC_8446_Standard_Library_Integration
import Testing

extension IETF.RFC.`8446`.Alert {
    @Suite
    struct `Codable` {

        @Test
        func `Alert round-trips through JSON`() throws {
            let alert = IETF.RFC.`8446`.Alert(level: .fatal, description: .handshakeFailure)
            let data = try JSONEncoder().encode(alert)
            let decoded = try JSONDecoder().decode(IETF.RFC.`8446`.Alert.self, from: data)
            #expect(decoded == alert)
        }

        @Test
        func `Protocol version round-trips through JSON`() throws {
            let version = IETF.RFC.`8446`.ProtocolVersion(major: 3, minor: 4)
            let data = try JSONEncoder().encode(version)
            let decoded = try JSONDecoder().decode(IETF.RFC.`8446`.ProtocolVersion.self, from: data)
            #expect(decoded == version)
        }
    }
}
