import IETF_RFC_8446
import Testing

@Suite struct `IETF.RFC.8446 Truncation Tests` {
    static let random: [Byte] = (0..<32).map { Byte(UInt8($0)) }

    static func extensions() throws -> [IETF.RFC.`8446`.Extension.Data] {
        [try IETF.RFC.`8446`.Extension.Data(type: .cookie, data: [Byte(1), Byte(2)])]
    }

    static func expect<Value, Failure: Swift.Error & Equatable>(
        _ wire: [Byte],
        truncated: Failure,
        trailing: Failure,
        _ parse: ([Byte]) throws(Failure) -> Value,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        for count in wire.indices {
            #expect(throws: truncated, "\(count) of \(wire.count) bytes", sourceLocation: sourceLocation) {
                _ = try parse(Array(wire.prefix(count)))
            }
        }
        #expect(throws: trailing, sourceLocation: sourceLocation) { _ = try parse(wire + [Byte(0)]) }
    }

    @Test func `an extension cut short or followed by a byte is refused`() throws {
        Self.expect(try IETF.RFC.`8446`.Extension.Data(type: .cookie, data: [Byte(1)]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.Data.Error) in try IETF.RFC.`8446`.Extension.Data(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.CertificateAuthorities(authorities: [[Byte(1), Byte(2)]]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.CertificateAuthorities.Error) in try IETF.RFC.`8446`.Extension.CertificateAuthorities(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.Cookie(cookie: [Byte(1), Byte(2)]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.Cookie.Error) in try IETF.RFC.`8446`.Extension.Cookie(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Extension.EarlyData.Ticket(maxEarlyDataSize: 1).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.EarlyData.Error) in try IETF.RFC.`8446`.Extension.EarlyData.Ticket(binary: bytes)
        }
        Self.expect(
            try IETF.RFC.`8446`.Extension.OidFilters(filters: [
                IETF.RFC.`8446`.Extension.OidFilters.Filter(certificateExtensionOID: [Byte(1)], certificateExtensionValues: [Byte(2)])
            ]).bytes,
            truncated: .truncated,
            trailing: .trailingData(1)
        ) {
            bytes throws(IETF.RFC.`8446`.Extension.OidFilters.Error) in try IETF.RFC.`8446`.Extension.OidFilters(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(keModes: [.pskKe, .pskDheKe]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error) in try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.ed25519]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error) in try IETF.RFC.`8446`.Extension.SignatureAlgorithms(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(supportedSignatureAlgorithms: [.ed25519]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.Error) in try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Extension.SupportedGroups(namedGroupList: [.x25519]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.SupportedGroups.Error) in try IETF.RFC.`8446`.Extension.SupportedGroups(binary: bytes)
        }
    }

    @Test func `a key share cut short or followed by a byte is refused`() throws {
        let entry = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1), Byte(2)])
        Self.expect(try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(clientShares: [entry]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.KeyShare.Error) in try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Extension.KeyShare.ServerHello(serverShare: entry).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.KeyShare.Error) in try IETF.RFC.`8446`.Extension.KeyShare.ServerHello(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest(selectedGroup: .x25519).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.KeyShare.Error) in try IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest(binary: bytes)
        }
    }

    @Test func `a pre-shared key cut short or followed by a byte is refused`() throws {
        let offered = try IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks(
            identities: [IETF.RFC.`8446`.Extension.PreSharedKey.Identity(identity: [Byte(1)], obfuscatedTicketAge: 1)],
            binders: [Self.random]
        )
        Self.expect(offered.bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) in try IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello(selectedIdentity: 1).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) in try IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello(binary: bytes)
        }
    }

    @Test func `supported versions cut short or followed by a byte are refused`() throws {
        Self.expect(try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(versions: [.tls1_3]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error) in try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error) in try IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(binary: bytes)
        }
    }

    @Test func `a handshake message cut short or followed by a byte is refused`() throws {
        Self.expect(
            try IETF.RFC.`8446`.Handshake.Certificate(certificateList: [IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1)], extensions: Self.extensions())]).bytes,
            truncated: .truncated,
            trailing: .trailingData(1)
        ) {
            bytes throws(IETF.RFC.`8446`.Handshake.Certificate.Error) in try IETF.RFC.`8446`.Handshake.Certificate(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Handshake.CertificateRequest(certificateRequestContext: [Byte(1)], extensions: Self.extensions()).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Handshake.CertificateRequest.Error) in try IETF.RFC.`8446`.Handshake.CertificateRequest(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Handshake.CertificateVerify(algorithm: .ed25519, signature: [Byte(1)]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Handshake.CertificateVerify.Error) in try IETF.RFC.`8446`.Handshake.CertificateVerify(binary: bytes)
        }
        Self.expect(
            try IETF.RFC.`8446`.Handshake.ClientHello(random: Self.random, cipherSuites: [.aes128GcmSha256], extensions: Self.extensions()).bytes,
            truncated: .truncated,
            trailing: .trailingData(1)
        ) {
            bytes throws(IETF.RFC.`8446`.Handshake.ClientHello.Error) in try IETF.RFC.`8446`.Handshake.ClientHello(binary: bytes)
        }
        Self.expect(
            try IETF.RFC.`8446`.Handshake.ServerHello(random: Self.random, cipherSuite: .aes128GcmSha256, extensions: Self.extensions()).bytes,
            truncated: .truncated,
            trailing: .trailingData(1)
        ) {
            bytes throws(IETF.RFC.`8446`.Handshake.ServerHello.Error) in try IETF.RFC.`8446`.Handshake.ServerHello(binary: bytes)
        }
        Self.expect(try IETF.RFC.`8446`.Handshake.EncryptedExtensions(extensions: Self.extensions()).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Handshake.EncryptedExtensions.Error) in try IETF.RFC.`8446`.Handshake.EncryptedExtensions(binary: bytes)
        }
        Self.expect(
            try IETF.RFC.`8446`.Handshake.NewSessionTicket(ticketLifetime: 1, ticketAgeAdd: 2, ticketNonce: [Byte(3)], ticket: [Byte(4)], extensions: Self.extensions()).bytes,
            truncated: .truncated,
            trailing: .trailingData(1)
        ) {
            bytes throws(IETF.RFC.`8446`.Handshake.NewSessionTicket.Error) in try IETF.RFC.`8446`.Handshake.NewSessionTicket(binary: bytes)
        }
        Self.expect(IETF.RFC.`8446`.Handshake.KeyUpdate(requestUpdate: .updateRequested).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.Handshake.KeyUpdate.Error) in try IETF.RFC.`8446`.Handshake.KeyUpdate(binary: bytes)
        }
    }

    @Test func `a structure without content refuses any byte`() {
        #expect(throws: IETF.RFC.`8446`.Extension.EarlyData.Error.trailingData(1)) { try IETF.RFC.`8446`.Extension.EarlyData.Indication(binary: [Byte(0)]) }
        #expect(throws: IETF.RFC.`8446`.Extension.PostHandshakeAuth.Error.trailingData(1)) { try IETF.RFC.`8446`.Extension.PostHandshakeAuth(binary: [Byte(0)]) }
        #expect(throws: IETF.RFC.`8446`.Handshake.EndOfEarlyData.Error.trailingData(1)) { try IETF.RFC.`8446`.Handshake.EndOfEarlyData(binary: [Byte(0)]) }
    }

    @Test func `a message envelope states exactly the bytes that follow it`() throws {
        let wire = try IETF.RFC.`8446`.Handshake.Message(type: .finished, body: [Byte(1), Byte(2)]).bytes
        for count in 0..<4 {
            #expect(throws: IETF.RFC.`8446`.Handshake.Message.Error.truncated) { try IETF.RFC.`8446`.Handshake.Message(binary: wire.prefix(count)) }
        }
        #expect(throws: IETF.RFC.`8446`.Handshake.Message.Error.lengthMismatch(2, 1)) { try IETF.RFC.`8446`.Handshake.Message(binary: wire.dropLast()) }
        #expect(throws: IETF.RFC.`8446`.Handshake.Message.Error.lengthMismatch(2, 3)) { try IETF.RFC.`8446`.Handshake.Message(binary: wire + [Byte(0)]) }
    }

    @Test func `an HKDF label cut short or followed by a byte is refused`() throws {
        Self.expect(try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: "key", context: [Byte(1)]).bytes, truncated: .truncated, trailing: .trailingData(1)) {
            bytes throws(IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error) in try IETF.RFC.`8446`.KeySchedule.HkdfLabel(binary: bytes)
        }
    }

    @Test func `a record cut short is refused and what follows it is left alone`() throws {
        let record = try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: [Byte(1), Byte(2)])
        for count in record.bytes.indices {
            #expect(throws: IETF.RFC.`8446`.Record.Error.truncated(count)) { try IETF.RFC.`8446`.Record(binary: record.bytes.prefix(count)) }
        }
        #expect(try IETF.RFC.`8446`.Record(binary: record.bytes + [Byte(9)]) == record)
    }
}
