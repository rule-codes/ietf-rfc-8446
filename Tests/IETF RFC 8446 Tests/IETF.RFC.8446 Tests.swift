import Testing

@testable import IETF_RFC_8446

enum `IETF.RFC.8446.ProtocolVersion Tests` {}

extension `IETF.RFC.8446.ProtocolVersion Tests` {
    @Suite struct Unit {
        @Test
        func `TLS version values`() {
            #expect(IETF.RFC.`8446`.ProtocolVersion.tls1_0.rawValue == 0x0301)
            #expect(IETF.RFC.`8446`.ProtocolVersion.tls1_1.rawValue == 0x0302)
            #expect(IETF.RFC.`8446`.ProtocolVersion.tls1_2.rawValue == 0x0303)
            #expect(IETF.RFC.`8446`.ProtocolVersion.tls1_3.rawValue == 0x0304)
        }

        @Test
        func `Legacy version is TLS 1.2`() {
            #expect(IETF.RFC.`8446`.ProtocolVersion.legacy == .tls1_2)
        }

        @Test
        func `Version components`() {
            let v = IETF.RFC.`8446`.ProtocolVersion.tls1_3
            #expect(v.major == 3)
            #expect(v.minor == 4)
        }

        @Test
        func `Versions are comparable`() {
            #expect(IETF.RFC.`8446`.ProtocolVersion.tls1_2 < IETF.RFC.`8446`.ProtocolVersion.tls1_3)
        }
    }
}

enum `IETF.RFC.8446.ContentType Tests` {}

extension `IETF.RFC.8446.ContentType Tests` {
    @Suite struct Unit {
        @Test
        func `Content type values`() {
            #expect(IETF.RFC.`8446`.ContentType.invalid.rawValue == 0)
            #expect(IETF.RFC.`8446`.ContentType.changeCipherSpec.rawValue == 20)
            #expect(IETF.RFC.`8446`.ContentType.alert.rawValue == 21)
            #expect(IETF.RFC.`8446`.ContentType.handshake.rawValue == 22)
            #expect(IETF.RFC.`8446`.ContentType.applicationData.rawValue == 23)
        }
    }
}

enum `IETF.RFC.8446.Record Tests` {}

extension `IETF.RFC.8446.Record Tests` {
    @Suite struct Unit {
        @Test
        func `Create TLS record`() throws {
            let record = try IETF.RFC.`8446`.Record(
                contentType: .handshake,
                fragment: [1, 2, 3, 4].map(Byte.init(bitPattern:))
            )

            #expect(record.contentType == .handshake)
            #expect(record.legacyVersion == .legacy)
            #expect(record.fragment == [1, 2, 3, 4].map(Byte.init(bitPattern:)))
        }

        @Test
        func `Serialize record`() throws {
            let record = try IETF.RFC.`8446`.Record(
                contentType: .applicationData,
                fragment: [0x01, 0x02, 0x03].map(Byte.init(bitPattern:))
            )

            var buffer: [Byte] = []
            IETF.RFC.`8446`.Record.serialize(record, into: &buffer)

            #expect(buffer.count == 8)
            #expect(buffer[0] == Byte(bitPattern: 23))
            #expect(buffer[1] == Byte(bitPattern: 0x03))
            #expect(buffer[2] == Byte(bitPattern: 0x03))
            #expect(buffer[3] == Byte(bitPattern: 0x00))
            #expect(buffer[4] == Byte(bitPattern: 0x03))
        }

        @Test
        func `Parse record`() throws {
            let bytes: [Byte] = [
                22,
                0x03, 0x03,
                0x00, 0x04,
                1, 2, 3, 4,
            ].map(Byte.init(bitPattern:))

            let record = try IETF.RFC.`8446`.Record(binary: bytes)

            #expect(record.contentType == .handshake)
            #expect(record.legacyVersion == .tls1_2)
            #expect(record.fragment == [1, 2, 3, 4].map(Byte.init(bitPattern:)))
        }

        @Test
        func `Reject oversized fragment`() {
            let largeFragment: [Byte] = Array(repeating: Byte(0), count: 16385)

            #expect(throws: IETF.RFC.`8446`.Record.Error.self) {
                try IETF.RFC.`8446`.Record(contentType: .applicationData, fragment: largeFragment)
            }
        }

        @Test
        func `Record limits`() {
            #expect(IETF.RFC.`8446`.Record.Limits.maxPlaintextLength == 16384)
            #expect(IETF.RFC.`8446`.Record.Limits.maxCiphertextLength == 16640)
            #expect(IETF.RFC.`8446`.Record.Limits.headerSize == 5)
        }
    }
}

enum `IETF.RFC.8446.CipherSuite Tests` {}

extension `IETF.RFC.8446.CipherSuite Tests` {
    @Suite struct Unit {
        @Test
        func `TLS 1.3 cipher suite values`() {
            #expect(IETF.RFC.`8446`.CipherSuite.aes128GcmSha256.rawValue == 0x1301)
            #expect(IETF.RFC.`8446`.CipherSuite.aes256GcmSha384.rawValue == 0x1302)
            #expect(IETF.RFC.`8446`.CipherSuite.chacha20Poly1305Sha256.rawValue == 0x1303)
        }

        @Test
        func `Cipher suite classification`() {
            #expect(IETF.RFC.`8446`.CipherSuite.aes128GcmSha256.isTLS13 == true)
            #expect(IETF.RFC.`8446`.CipherSuite(rawValue: 0x002F).isTLS13 == false)
        }

        @Test
        func `Cipher suite properties`() {
            let cs = IETF.RFC.`8446`.CipherSuite.aes256GcmSha384
            #expect(cs.aeadAlgorithm == "AES-256-GCM")
            #expect(cs.hashAlgorithm == "SHA-384")
            #expect(cs.keyLength == 32)
        }
    }
}

enum `IETF.RFC.8446.Alert Tests` {}

extension `IETF.RFC.8446.Alert Tests` {
    @Suite struct Unit {
        @Test
        func `Alert level values`() {
            #expect(IETF.RFC.`8446`.Alert.Level.warning.rawValue == 1)
            #expect(IETF.RFC.`8446`.Alert.Level.fatal.rawValue == 2)
        }

        @Test
        func `Alert description values`() {
            #expect(IETF.RFC.`8446`.Alert.Description.closeNotify.rawValue == 0)
            #expect(IETF.RFC.`8446`.Alert.Description.handshakeFailure.rawValue == 40)
            #expect(IETF.RFC.`8446`.Alert.Description.noApplicationProtocol.rawValue == 120)
        }

        @Test
        func `Create fatal alert`() {
            let alert = IETF.RFC.`8446`.Alert.fatal(.handshakeFailure)
            #expect(alert.level == .fatal)
            #expect(alert.alertDescription == .handshakeFailure)
        }

        @Test
        func `Serialize alert`() {
            let alert = IETF.RFC.`8446`.Alert.closeNotify

            var buffer: [Byte] = []
            IETF.RFC.`8446`.Alert.serialize(alert, into: &buffer)

            #expect(buffer.count == 2)
            #expect(buffer[0] == Byte(bitPattern: 1))
            #expect(buffer[1] == Byte(bitPattern: 0))
        }

        @Test
        func `Parse alert from two bytes`() throws {
            let alert = try IETF.RFC.`8446`.Alert(binary: [Byte(bitPattern: 2), Byte(bitPattern: 40)])
            #expect(alert == .fatal(.handshakeFailure))
        }

        @Test
        func `Parse alert errors`() {
            #expect(throws: IETF.RFC.`8446`.Alert.Error.truncated) {
                try IETF.RFC.`8446`.Alert(binary: [Byte(bitPattern: 2)])
            }
            #expect(throws: IETF.RFC.`8446`.Alert.Error.trailingData(1)) {
                try IETF.RFC.`8446`.Alert(binary: [Byte(bitPattern: 2), Byte(bitPattern: 40), Byte(bitPattern: 0)])
            }
            #expect(throws: IETF.RFC.`8446`.Alert.Error.unknownLevel(9)) {
                try IETF.RFC.`8446`.Alert(binary: [Byte(bitPattern: 9), Byte(bitPattern: 40)])
            }
        }
    }
}

extension `IETF.RFC.8446.Handshake.Message Tests` {
    @Suite struct Unit {
        @Test
        func `Handshake message type values`() {
            #expect(IETF.RFC.`8446`.Handshake.MessageType.clientHello.rawValue == 1)
            #expect(IETF.RFC.`8446`.Handshake.MessageType.serverHello.rawValue == 2)
            #expect(IETF.RFC.`8446`.Handshake.MessageType.certificate.rawValue == 11)
            #expect(IETF.RFC.`8446`.Handshake.MessageType.finished.rawValue == 20)
        }

        @Test
        func `Serialize handshake message`() throws {
            let message = try IETF.RFC.`8446`.Handshake.Message(
                type: .clientHello,
                body: [1, 2, 3, 4, 5].map(Byte.init(bitPattern:))
            )

            var buffer: [Byte] = []
            IETF.RFC.`8446`.Handshake.Message.serialize(message, into: &buffer)

            #expect(buffer.count == 9)
            #expect(buffer[0] == Byte(bitPattern: 1))
            #expect(buffer[1] == Byte(bitPattern: 0))
            #expect(buffer[2] == Byte(bitPattern: 0))
            #expect(buffer[3] == Byte(bitPattern: 5))
        }
    }
}

extension `IETF.RFC.8446.Extension.Data Tests` {
    @Suite struct Unit {
        @Test
        func `Extension type values`() {
            #expect(IETF.RFC.`8446`.ExtensionType.serverName.rawValue == 0)
            #expect(IETF.RFC.`8446`.ExtensionType.supportedGroups.rawValue == 10)
            #expect(IETF.RFC.`8446`.ExtensionType.signatureAlgorithms.rawValue == 13)
            #expect(IETF.RFC.`8446`.ExtensionType.alpn.rawValue == 16)
            #expect(IETF.RFC.`8446`.ExtensionType.supportedVersions.rawValue == 43)
            #expect(IETF.RFC.`8446`.ExtensionType.keyShare.rawValue == 51)
        }

        @Test
        func `Named group values`() {
            #expect(IETF.RFC.`8446`.Extension.NamedGroup.x25519.rawValue == 0x001D)
            #expect(IETF.RFC.`8446`.Extension.NamedGroup.secp256r1.rawValue == 0x0017)
        }

        @Test
        func `Signature scheme values`() {
            #expect(IETF.RFC.`8446`.Extension.SignatureScheme.ed25519.rawValue == 0x0807)
            #expect(IETF.RFC.`8446`.Extension.SignatureScheme.rsaPssRsaeSha256.rawValue == 0x0804)
        }

        @Test
        func `Serialize extension`() throws {
            let ext = try IETF.RFC.`8446`.Extension.Data(
                type: .serverName,
                data: [0x00, 0x05, 0x68, 0x65, 0x6C, 0x6C, 0x6F].map(Byte.init(bitPattern:))
            )

            var buffer: [Byte] = []
            IETF.RFC.`8446`.Extension.Data.serialize(ext, into: &buffer)

            #expect(buffer.count == 11)
            #expect(buffer[0] == Byte(bitPattern: 0))
            #expect(buffer[1] == Byte(bitPattern: 0))
        }
    }
}

enum `IETF.RFC.8446.Handshake.ServerHello.Downgrade Tests` {}

extension `IETF.RFC.8446.Handshake.ServerHello.Downgrade Tests` {
    @Suite struct Unit {
        static func hello(ending tail: [UInt8]) throws -> IETF.RFC.`8446`.Handshake.ServerHello {
            let random = [UInt8](repeating: 0x5A, count: 32 - tail.count) + tail
            return try IETF.RFC.`8446`.Handshake.ServerHello(
                random: random.map { Byte($0) },
                cipherSuite: .aes128GcmSha256,
                extensions: []
            )
        }

        @Test
        func `The marks are the bytes of RFC 8446 section 4.1.3`() {
            typealias Downgrade = IETF.RFC.`8446`.Handshake.ServerHello.Downgrade
            #expect(Downgrade.tls1_2.bytes.map(\.underlying) == [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01])
            #expect(Downgrade.tls1_1.bytes.map(\.underlying) == [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00])
        }

        @Test
        func `A server random that ends with a mark reads as that mark`() throws {
            #expect(try Self.hello(ending: [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01]).downgrade == .tls1_2)
            #expect(try Self.hello(ending: [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00]).downgrade == .tls1_1)
        }
    }

    @Suite struct `Edge Case` {
        @Test
        func `A server random without a mark reads as none`() throws {
            #expect(try Unit.hello(ending: []).downgrade == nil)
            #expect(try Unit.hello(ending: [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x02]).downgrade == nil)
            #expect(try Unit.hello(ending: [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01, 0x00]).downgrade == nil)
        }
    }
}
