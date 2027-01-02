import Testing

@testable import IETF_RFC_8446

enum `IETF.RFC.8446.Extension Tests` {}

extension `IETF.RFC.8446.Extension Tests` {
    @Suite struct Bounds {
        private static let emptyVector16: [Byte] = [Byte(0), Byte(0)]

        @Test
        func `an empty supported groups list is refused`() {
            #expect(throws: IETF.RFC.`8446`.Extension.SupportedGroups.Error.self) {
                try IETF.RFC.`8446`.Extension.SupportedGroups(binary: Self.emptyVector16)
            }
        }

        @Test
        func `an empty signature algorithms list is refused`() {
            #expect(throws: IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error.self) {
                try IETF.RFC.`8446`.Extension.SignatureAlgorithms(binary: Self.emptyVector16)
            }
        }

        @Test
        func `an empty certificate signature algorithms list is refused`() {
            #expect(throws: IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.Error.self) {
                try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(binary: Self.emptyVector16)
            }
        }

        @Test
        func `an empty PSK key exchange mode list is refused`() {
            #expect(throws: IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error.self) {
                try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(binary: [Byte(0)])
            }
        }

        @Test
        func `an empty cookie is refused`() {
            #expect(throws: IETF.RFC.`8446`.Extension.Cookie.Error.self) {
                try IETF.RFC.`8446`.Extension.Cookie(binary: Self.emptyVector16)
            }
        }

        @Test
        func `non-empty lists still parse`() throws {
            _ = try IETF.RFC.`8446`.Extension.SupportedGroups(binary: [Byte](bitPatterns: [0, 2, 0, 0x1D]))
            _ = try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(binary: [Byte](bitPatterns: [1, 1]))
            _ = try IETF.RFC.`8446`.Extension.Cookie(binary: [Byte](bitPatterns: [0, 1, 0xAB]))
        }
    }
}
