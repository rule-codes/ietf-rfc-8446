import Binary
import Cardinal
import Testing

@testable import IETF_RFC_8446

extension RFC8448 {
    static var serverFlight: [Byte] {
        encryptedExtensions + certificate + certificateVerify + serverFinished
    }

    static let tagLength = 16
}

enum `IETF.RFC.8446.Record.Protection Tests` {}

extension `IETF.RFC.8446.Record.Protection Tests` {
    @Suite struct Vectors {

        @Test
        func `nonce of the first record is the write IV`() throws {
            let nonce = try IETF.RFC.`8446`.Record.Protection.nonce(
                writeIV: RFC8448.serverHandshakeWriteIV,
                sequenceNumber: 0
            )
            #expect(nonce == RFC8448.serverHandshakeWriteIV)
        }

        @Test
        func `nonce XORs the sequence number into the low bytes`() throws {
            let nonce = try IETF.RFC.`8446`.Record.Protection.nonce(
                writeIV: RFC8448.serverApplicationWriteIV,
                sequenceNumber: 1
            )
            #expect(nonce == hex("cf 78 2b 88 dd 83 54 9a ad f1 e9 85"))

            let wide = try IETF.RFC.`8446`.Record.Protection.nonce(
                writeIV: hex("ff ff ff ff 00 00 00 00 00 00 00 00"),
                sequenceNumber: 0x0102_0304_0506_0708
            )
            #expect(wide == hex("ff ff ff ff 01 02 03 04 05 06 07 08"))
        }

        @Test
        func `nonce refuses a write IV shorter than 8 bytes`() {
            #expect(throws: IETF.RFC.`8446`.Record.Protection.Error.writeIVTooShort(7)) {
                try IETF.RFC.`8446`.Record.Protection.nonce(writeIV: hex("00 01 02 03 04 05 06"), sequenceNumber: 0)
            }
        }

        @Test
        func `additional data of the server handshake record`() throws {
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(
                content: RFC8448.serverFlight,
                type: .handshake
            )
            let length = inner.bytes.count + RFC8448.tagLength
            let aad = try IETF.RFC.`8446`.Record.Protection.additionalData(length: Cardinal(UInt(length)))
            #expect(aad == hex("17 03 03 02 a2"))
        }

        @Test
        func `additional data of the client Finished and NewSessionTicket records`() throws {
            let finished = try IETF.RFC.`8446`.Record.InnerPlaintext(
                content: RFC8448.clientFinished,
                type: .handshake
            )
            #expect(
                try IETF.RFC.`8446`.Record.Protection.additionalData(
                    length: Cardinal(UInt(finished.bytes.count + RFC8448.tagLength))
                ) == hex("17 03 03 00 35")
            )

            let ticket = try IETF.RFC.`8446`.Record.InnerPlaintext(
                content: RFC8448.newSessionTicket,
                type: .handshake
            )
            #expect(
                try IETF.RFC.`8446`.Record.Protection.additionalData(
                    length: Cardinal(UInt(ticket.bytes.count + RFC8448.tagLength))
                ) == hex("17 03 03 00 de")
            )
        }

        @Test
        func `additional data refuses a length over 2^14 + 256`() {
            #expect(throws: IETF.RFC.`8446`.Record.Protection.Error.ciphertextTooLarge(16641)) {
                try IETF.RFC.`8446`.Record.Protection.additionalData(length: 16641)
            }
        }

        @Test
        func `encrypted record header equals the additional data`() throws {
            let sealed = [Byte](repeating: Byte(0xAB), count: 674)
            let record = try IETF.RFC.`8446`.Record(encryptedRecord: sealed)
            #expect(record.contentType == .applicationData)
            #expect(record.legacyVersion == .tls1_2)
            let aad = try IETF.RFC.`8446`.Record.Protection.additionalData(length: Cardinal(UInt(sealed.count)))
            #expect(Array(record.bytes.prefix(5)) == aad)
            #expect(try IETF.RFC.`8446`.Record(binary: record.bytes) == record)
        }
    }
}

enum `IETF.RFC.8446.Record.InnerPlaintext Tests` {}

extension `IETF.RFC.8446.Record.InnerPlaintext Tests` {
    @Suite struct Unit {

        @Test
        func `encodes content, type and zero padding`() throws {
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(
                content: hex("01 02"),
                type: .applicationData,
                padding: 3
            )
            #expect(inner.bytes == hex("01 02 17 00 00 00"))
        }

        @Test
        func `decodes by the last non-zero byte`() throws {
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(binary: hex("01 00 02 16 00 00 00"))
            #expect(inner.content == hex("01 00 02"))
            #expect(inner.type == .handshake)
            #expect(inner.padding == 3)
        }

        @Test
        func `server flight round-trips`() throws {
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(
                content: RFC8448.serverFlight,
                type: .handshake
            )
            #expect(inner.bytes == RFC8448.serverFlight + [Byte(0x16)])
            #expect(try IETF.RFC.`8446`.Record.InnerPlaintext(binary: inner.bytes) == inner)
        }

        @Test
        func `all zeros has no content type`() {
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.missingContentType) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(binary: hex("00 00 00"))
            }
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.missingContentType) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(binary: [Byte]())
            }
        }

        @Test
        func `empty handshake and alert content are refused, empty application data is not`() throws {
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.emptyContent(.handshake)) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(binary: hex("16 00"))
            }
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.emptyContent(.alert)) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(binary: hex("15"))
            }
            let empty = try IETF.RFC.`8446`.Record.InnerPlaintext(binary: hex("17 00 00"))
            #expect(empty.content.isEmpty)
            #expect(empty.type == .applicationData)
        }

        @Test
        func `length over 2^14 + 1 is refused`() {
            let content = [Byte](repeating: Byte(1), count: 16384)
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.tooLarge(16386)) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(content: content, type: .applicationData, padding: 1)
            }
            #expect(throws: IETF.RFC.`8446`.Record.InnerPlaintext.Error.tooLarge(16386)) {
                try IETF.RFC.`8446`.Record.InnerPlaintext(binary: content + hex("17 00"))
            }
        }
    }
}

enum `IETF.RFC.8446.Handshake.CertificateVerify.Context Tests` {}

extension `IETF.RFC.8446.Handshake.CertificateVerify.Context Tests` {
    @Suite struct Vectors {

        @Test
        func `server content over the RFC 8448 transcript`() throws {
            let witness = IETF.RFC.`8446`.KeySchedule.Witness.sha256
            let transcript =
                RFC8448.clientHello + RFC8448.serverHello + RFC8448.encryptedExtensions
                + RFC8448.certificate
            let hash = witness.hash(transcript)
            let content = IETF.RFC.`8446`.Handshake.CertificateVerify.content(.server, transcriptHash: hash)

            let context = Array("TLS 1.3, server CertificateVerify".utf8).map { Byte($0) }
            #expect(content.count == 64 + 33 + 1 + 32)
            #expect(Array(content.prefix(64)) == [Byte](repeating: Byte(0x20), count: 64))
            #expect(Array(content[64..<97]) == context)
            #expect(content[97] == Byte(0))
            #expect(Array(content.suffix(32)) == hash)
        }

        @Test
        func `client context string`() {
            let content = IETF.RFC.`8446`.Handshake.CertificateVerify.content(.client, transcriptHash: [])
            let context = Array("TLS 1.3, client CertificateVerify".utf8).map { Byte($0) }
            #expect(content == [Byte](repeating: Byte(0x20), count: 64) + context + [Byte(0)])
        }
    }
}

enum `IETF.RFC.8446.Handshake.Reader Tests` {}

extension `IETF.RFC.8446.Handshake.Reader Tests` {
    @Suite struct Vectors {

        var expected: [IETF.RFC.`8446`.Handshake.Message] {
            get throws {
                [
                    try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.encryptedExtensions),
                    try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.certificate),
                    try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.certificateVerify),
                    try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.serverFinished),
                ]
            }
        }

        @Test
        func `splits one record of four messages`() throws {
            var reader = IETF.RFC.`8446`.Handshake.Reader()
            reader.append(RFC8448.serverFlight)
            var messages: [IETF.RFC.`8446`.Handshake.Message] = []
            while let message = try reader.next() {
                messages.append(message)
            }
            #expect(messages == (try expected))
            #expect(messages.map(\.type) == [.encryptedExtensions, .certificate, .certificateVerify, .finished])
            #expect(reader.pending == 0)
        }

        @Test
        func `joins messages across records of every size`() throws {
            let flight = RFC8448.serverFlight
            for size in [1, 2, 3, 5, 7, 41, 100, 445] {
                var reader = IETF.RFC.`8446`.Handshake.Reader()
                var messages: [IETF.RFC.`8446`.Handshake.Message] = []
                var offset = 0
                while offset < flight.count {
                    let end = min(offset + size, flight.count)
                    reader.append(flight[offset..<end])
                    offset = end
                    while let message = try reader.next() {
                        messages.append(message)
                    }
                }
                #expect(messages == (try expected), "record size \(size)")
                #expect(reader.pending == 0)
            }
        }

        @Test
        func `waits on a partial message and reports it pending`() throws {
            var reader = IETF.RFC.`8446`.Handshake.Reader()
            reader.append(RFC8448.certificate.prefix(100))
            #expect(try reader.next() == nil)
            #expect(reader.pending == 100)
            reader.append(RFC8448.certificate.dropFirst(100))
            #expect(try reader.next() == (try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.certificate)))
            #expect(reader.pending == 0)
        }

        @Test
        func `refuses a body over its maximum`() {
            var reader = IETF.RFC.`8446`.Handshake.Reader(maximumBodyLength: 0x100)
            reader.append(RFC8448.certificate.prefix(4))
            #expect(throws: IETF.RFC.`8446`.Handshake.Message.Error.bodyTooLong(0x1b9)) {
                try reader.next()
            }
        }
    }
}
