import Cardinal
import Testing

@testable import IETF_RFC_8446

@Suite struct `IETF.RFC.8446 Limit Tests` {
    static let random: [Byte] = (0..<32).map { Byte(UInt8($0)) }

    static func filler(_ count: Int) -> [Byte] { [Byte](repeating: Byte(0xAB), count: count) }

    static func header(_ bytes: some Swift.Collection<Byte>, _ count: Int) -> [UInt8] { bytes.prefix(count).map(\.underlying) }

    static func extensions(block length: Int) throws -> [IETF.RFC.`8446`.Extension.Data] {
        let first = min(length / 2, 0xFFFF)
        return [
            try IETF.RFC.`8446`.Extension.Data(type: .cookie, data: filler(first)),
            try IETF.RFC.`8446`.Extension.Data(type: .cookie, data: filler(length - first - 8)),
        ]
    }

    @Test func `a list at its largest count states its length`() throws {
        let modes = try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(keModes: Array(repeating: .pskKe, count: 255)).bytes
        #expect(modes.count == 256 && Self.header(modes, 1) == [0xFF])
        let versions = try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(versions: Array(repeating: .tls1_3, count: 127)).bytes
        #expect(versions.count == 255 && Self.header(versions, 1) == [0xFE])
        let groups = try IETF.RFC.`8446`.Extension.SupportedGroups(namedGroupList: Array(repeating: .x25519, count: 32766)).bytes
        #expect(groups.count == 0xFFFE && Self.header(groups, 2) == [0xFF, 0xFC])
        let algorithms = try IETF.RFC.`8446`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: Array(repeating: .ed25519, count: 32766)).bytes
        #expect(algorithms.count == 0xFFFE && Self.header(algorithms, 2) == [0xFF, 0xFC])
        let certificate = try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(supportedSignatureAlgorithms: Array(repeating: .ed25519, count: 32766)).bytes
        #expect(certificate.count == 0xFFFE && Self.header(certificate, 2) == [0xFF, 0xFC])
    }

    @Test func `an extension at its largest size fills extension_data`() throws {
        let cookie = try IETF.RFC.`8446`.Extension.Cookie(cookie: Self.filler(0xFFFD)).extensionData.data
        #expect(cookie.count == 0xFFFF && Self.header(cookie, 2) == [0xFF, 0xFD])
        let authorities = try IETF.RFC.`8446`.Extension.CertificateAuthorities(authorities: [Self.filler(0xFFFB)]).extensionData.data
        #expect(authorities.count == 0xFFFF && Self.header(authorities, 4) == [0xFF, 0xFD, 0xFF, 0xFB])
        let shares = try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(clientShares: [.init(group: .x25519, keyExchange: Self.filler(0xFFF9))]).extensionData.data
        #expect(shares.count == 0xFFFF && Self.header(shares, 6) == [0xFF, 0xFD, 0x00, 0x1D, 0xFF, 0xF9])
        let filters = try IETF.RFC.`8446`.Extension.OidFilters(filters: [
            .init(certificateExtensionOID: [Byte(1)], certificateExtensionValues: Self.filler(0xFFF9))
        ]).extensionData.data
        #expect(filters.count == 0xFFFF && Self.header(filters, 6) == [0xFF, 0xFD, 1, 1, 0xFF, 0xF9])
        #expect(try IETF.RFC.`8446`.Extension.Padding(length: 0xFFFF).extensionData.data == [Byte](repeating: Byte(0), count: 0xFFFF))
    }

    @Test func `a filter holds values of 65535 bytes`() throws {
        let filter = try IETF.RFC.`8446`.Extension.OidFilters.Filter(certificateExtensionOID: Self.filler(255), certificateExtensionValues: Self.filler(0xFFFF))
        #expect(filter.bytes.count == 1 + 255 + 2 + 0xFFFF)
        #expect(filter.bytes.dropFirst(256).prefix(2).map(\.underlying) == [0xFF, 0xFF])
    }

    @Test func `offered keys fill extension_data and one byte more is refused`() throws {
        func offered(_ count: Int) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) -> IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks {
            try .init(identities: [.init(identity: Self.filler(count), obfuscatedTicketAge: 1)], binders: [Self.random])
        }
        let largest = 0xFFFF - 2 - 6 - 2 - 33
        let data = try offered(largest).extensionData.data
        #expect(data.count == 0xFFFF)
        #expect(Self.header(data, 2) == [UInt8((largest + 6) >> 8), UInt8((largest + 6) & 0xFF)])
        #expect(data.dropFirst(2 + 6 + largest).prefix(3).map(\.underlying) == [0, 33, 32])
        #expect(throws: IETF.RFC.`8446`.Extension.PreSharedKey.Error.offeredPsksTooLong(0x1_0000)) { try offered(largest + 1) }
    }

    @Test func `a hello holds an extension block of 65535 bytes and not one more`() throws {
        let most = try Self.extensions(block: 0xFFFF)
        let over = try Self.extensions(block: 0x1_0000)
        let client = try IETF.RFC.`8446`.Handshake.ClientHello(
            random: Self.random,
            legacySessionID: Self.random,
            cipherSuites: Array(repeating: .aes128GcmSha256, count: 32767),
            legacyCompressionMethods: Self.filler(255),
            extensions: most
        )
        #expect(client.bytes.dropFirst(34).prefix(1) == [Byte(32)])
        #expect(client.bytes.dropFirst(67).prefix(2).map(\.underlying) == [0xFF, 0xFE])
        #expect(try IETF.RFC.`8446`.Handshake.ClientHello(binary: client.message.body) == client)
        let server = try IETF.RFC.`8446`.Handshake.ServerHello(random: Self.random, legacySessionIDEcho: Self.random, cipherSuite: .aes128GcmSha256, extensions: most)
        #expect(try IETF.RFC.`8446`.Handshake.ServerHello(binary: server.message.body) == server)
        #expect(throws: IETF.RFC.`8446`.Handshake.ServerHello.Error.extensionsTooLong(0x1_0000)) {
            try IETF.RFC.`8446`.Handshake.ServerHello(random: Self.random, cipherSuite: .aes128GcmSha256, extensions: over)
        }
        let encrypted = try IETF.RFC.`8446`.Handshake.EncryptedExtensions(extensions: most)
        #expect(Self.header(encrypted.bytes, 2) == [0xFF, 0xFF])
        #expect(try IETF.RFC.`8446`.Handshake.EncryptedExtensions(binary: encrypted.message.body) == encrypted)
    }

    @Test func `a certificate request holds a context of 255 bytes and an extension block of 65535`() throws {
        let request = try IETF.RFC.`8446`.Handshake.CertificateRequest(certificateRequestContext: Self.filler(255), extensions: Self.extensions(block: 0xFFFF))
        #expect(try IETF.RFC.`8446`.Handshake.CertificateRequest(binary: request.message.body) == request)
        #expect(throws: IETF.RFC.`8446`.Handshake.CertificateRequest.Error.extensionsTooLong(0x1_0000)) {
            try IETF.RFC.`8446`.Handshake.CertificateRequest(extensions: Self.extensions(block: 0x1_0000))
        }
    }

    @Test func `a certificate message fills a handshake message and one byte more is refused`() throws {
        func certificate(_ count: Int) throws -> IETF.RFC.`8446`.Handshake.Certificate {
            try .init(certificateRequestContext: Self.filler(255), certificateList: [.init(certificateData: Self.filler(count))])
        }
        let largest = 0xFF_FFFF - 1 - 255 - 3 - 5
        let body = try certificate(largest).message.body
        #expect(body.count == 0xFF_FFFF)
        #expect(body.dropFirst(256).prefix(3).map(\.underlying) == [0xFF, 0xFE, 0xFC])
        #expect(throws: IETF.RFC.`8446`.Handshake.Certificate.Error.certificateListTooLong(largest + 6)) { try certificate(largest + 1) }
    }

    @Test func `a certificate entry holds an extension block of 65535 bytes and not one more`() throws {
        let entry = try IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1)], extensions: Self.extensions(block: 0xFFFF))
        #expect(entry.bytes.count == entry.encodedLength)
        #expect(entry.bytes.dropFirst(4).prefix(2).map(\.underlying) == [0xFF, 0xFF])
        #expect(throws: IETF.RFC.`8446`.Handshake.Certificate.Error.entryExtensionsTooLong(0x1_0000)) {
            try IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1)], extensions: Self.extensions(block: 0x1_0000))
        }
    }

    @Test func `a signature holds 65535 bytes`() throws {
        let verify = try IETF.RFC.`8446`.Handshake.CertificateVerify(algorithm: .ed25519, signature: Self.filler(0xFFFF))
        #expect(try IETF.RFC.`8446`.Handshake.CertificateVerify(binary: verify.message.body) == verify)
    }

    @Test func `a Finished fills a handshake message`() throws {
        let finished = try IETF.RFC.`8446`.Handshake.Finished(verifyData: Self.filler(0xFF_FFFF))
        #expect(Self.header(finished.message.bytes, 4) == [20, 0xFF, 0xFF, 0xFF])
        #expect(try IETF.RFC.`8446`.Handshake.Finished(binary: finished.verifyData) == finished)
    }

    @Test func `a ticket holds a nonce of 255 bytes, a ticket of 65535 and an extension block of 65534`() throws {
        func ticket(_ length: Int) throws -> IETF.RFC.`8446`.Handshake.NewSessionTicket {
            try .init(ticketLifetime: 1, ticketAgeAdd: 2, ticketNonce: Self.filler(255), ticket: Self.filler(0xFFFF), extensions: Self.extensions(block: length))
        }
        let largest = try ticket(0xFFFE)
        #expect(try IETF.RFC.`8446`.Handshake.NewSessionTicket(binary: largest.message.body) == largest)
        #expect(throws: IETF.RFC.`8446`.Handshake.NewSessionTicket.Error.extensionsTooLong(0xFFFF)) { try ticket(0xFFFF) }
    }

    @Test func `a message with a body at the reader's maximum is read`() throws {
        var reader = IETF.RFC.`8446`.Handshake.Reader(maximumBodyLength: 3)
        let message = try IETF.RFC.`8446`.Handshake.Message(type: .finished, body: [Byte(1), Byte(2), Byte(3)])
        reader.append(message.bytes)
        #expect(try reader.next() == message)
    }

    @Test func `an HKDF label holds 255 bytes and a context of 255`() throws {
        let label = String(repeating: "a", count: 249)
        let value = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: label, context: Self.filler(255))
        #expect(value.bytes.count == 2 + 256 + 256)
        #expect(try IETF.RFC.`8446`.KeySchedule.HkdfLabel(binary: value.bytes) == value)
        #expect(try IETF.RFC.`8446`.KeySchedule.HkdfLabel.bytes(length: 32, label: label, context: Self.filler(255)) == value.bytes)
    }

    @Test func `a derivation refuses a label or a context that does not fit`() {
        #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidLabelLength(256)) {
            try IETF.RFC.`8446`.KeySchedule.expandLabel(.sha256, secret: Self.random, label: String(repeating: "a", count: 250), context: [], length: 32)
        }
        #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidContextLength(256)) {
            try IETF.RFC.`8446`.KeySchedule.expandLabel(.sha256, secret: Self.random, label: "key", context: Self.filler(256), length: 32)
        }
    }

    @Test func `a plaintext record holds 16384 bytes`() throws {
        let record = try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: Self.filler(16384))
        #expect(Self.header(record.bytes, 5) == [22, 3, 3, 0x40, 0])
        #expect(try IETF.RFC.`8446`.Record(binary: record.bytes) == record)
    }

    @Test func `an encrypted record holds 16640 bytes and not one more`() throws {
        let record = try IETF.RFC.`8446`.Record(encryptedRecord: Self.filler(16640))
        #expect(try IETF.RFC.`8446`.Record(binary: record.bytes) == record)
        #expect(throws: IETF.RFC.`8446`.Record.Error.fragmentTooLarge(16641)) { try IETF.RFC.`8446`.Record(encryptedRecord: Self.filler(16641)) }
        #expect(throws: IETF.RFC.`8446`.Record.Error.fragmentTooLarge(16641)) {
            try IETF.RFC.`8446`.Record(binary: [Byte](bitPatterns: [23, 3, 3, 0x41, 1]) + Self.filler(16641))
        }
    }

    @Test func `a record of only a header has an empty fragment`() throws {
        #expect(try IETF.RFC.`8446`.Record(binary: [Byte](bitPatterns: [23, 3, 3, 0, 0])).fragment.isEmpty)
    }

    @Test func `an inner plaintext holds 16385 bytes`() throws {
        let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(content: Self.filler(16384), type: .applicationData)
        #expect(inner.bytes.count == 16385)
        #expect(try IETF.RFC.`8446`.Record.InnerPlaintext(binary: inner.bytes) == inner)
        #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.contentTooLarge(16385)) {
            try IETF.RFC.`8446`.Record.InnerPlaintext(content: Self.filler(16385), type: .applicationData)
        }
    }

    @Test func `an inner plaintext refuses the content type invalid`() {
        #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.missingContentType) {
            try IETF.RFC.`8446`.Record.InnerPlaintext(content: [Byte(1)], type: .invalid)
        }
    }

    @Test func `a padding whose sum with the content does not fit in an Int is refused`() {
        #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.tooLarge(.max)) {
            try IETF.RFC.`8446`.Record.InnerPlaintext(content: [Byte(1)], type: .applicationData, padding: .max)
        }
        #expect(throws: IETF.RFC.`8446`.Extension.Padding.Error.invalidPaddingLength(.max)) {
            try IETF.RFC.`8446`.Extension.Padding(length: .max)
        }
    }

    @Test func `additional data takes a length of 16640`() throws {
        #expect(try IETF.RFC.`8446`.Record.Protection.additionalData(length: 16640).map(\.underlying) == [23, 3, 3, 0x41, 0])
    }

    @Test func `a sum of lengths stops at the largest Int`() {
        #expect(IETF.RFC.`8446`.Wire.length(of: [0, 1, 2]) { $0 } == 3)
        #expect(IETF.RFC.`8446`.Wire.length(of: [.max - 1, 1]) { $0 } == .max)
        #expect(IETF.RFC.`8446`.Wire.length(of: [.max, 1]) { $0 } == .max)
        #expect(IETF.RFC.`8446`.Wire.length(of: [.max, .max, .max]) { $0 } == .max)
    }

    @Test(arguments: [0, 1, 0xFF, 0x0102_0304_0506_0708, 0x8000_0000_0000_0000, .max - 1, .max] as [UInt64], [8, 9, 12, 20])
    func `a nonce is the write IV XOR the sequence number padded on the left`(sequenceNumber: UInt64, count: Int) throws {
        let writeIV = (0..<count).map { Byte(UInt8(truncatingIfNeeded: $0 * 37 + 11)) }
        let padded = [UInt8](repeating: 0, count: count - 8) + withUnsafeBytes(of: sequenceNumber.bigEndian) { unsafe Array($0) }
        let nonce = try IETF.RFC.`8446`.Record.Protection.nonce(writeIV: writeIV, sequenceNumber: sequenceNumber)
        #expect(nonce.map(\.underlying) == zip(writeIV, padded).map { $0.underlying ^ $1 })
    }

    @Test func `a block is read to its end and never past it`() throws {
        var reader = IETF.RFC.`8446`.Wire.Reader([Byte(1), Byte(2), Byte(3), Byte(4), Byte(5)])
        var block = try reader.block(1)
        #expect(try block.byte() == 1)
        #expect(throws: IETF.RFC.`8446`.Wire.Error.truncated) { try block.byte() }
        var pair = try reader.block(3)
        #expect(try pair.uint16() == 0x0203)
        #expect(throws: IETF.RFC.`8446`.Wire.Error.truncated) { try pair.uint16() }
        #expect(try reader.byte() == 5)
    }

    @Test func `padding of zeros is kept as given`() throws {
        #expect(try IETF.RFC.`8446`.Extension.Padding(padding: [Byte(0), Byte(0)]).bytes == [Byte(0), Byte(0)])
    }
}
