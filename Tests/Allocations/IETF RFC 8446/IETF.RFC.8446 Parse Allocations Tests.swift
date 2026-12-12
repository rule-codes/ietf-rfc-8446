#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Binary
    import IETF_RFC_8446
    import Testing

    extension Allocations {
        nonisolated(unsafe) static let extensionCertificateAuthorities: [Byte] = valid { try IETF.RFC.`8446`.Extension.CertificateAuthorities(authorities: [[Byte(1), Byte(2)]]) }

        nonisolated(unsafe) static let extensionCookie: [Byte] = valid { try IETF.RFC.`8446`.Extension.Cookie(cookie: [Byte(1)]) }

        nonisolated(unsafe) static let extensionData: [Byte] = valid { try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)]) }

        nonisolated(unsafe) static let extensionEarlyDataIndication: [Byte] = valid { try IETF.RFC.`8446`.Extension.EarlyData.Indication() }

        nonisolated(unsafe) static let extensionEarlyDataTicket: [Byte] = valid { try IETF.RFC.`8446`.Extension.EarlyData.Ticket(maxEarlyDataSize: 1) }

        nonisolated(unsafe) static let extensionKeyShareClientHello: [Byte] = valid {
            try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(clientShares: [IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1)])])
        }

        nonisolated(unsafe) static let extensionKeyShareHelloRetryRequest: [Byte] = valid { try IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest(selectedGroup: .x25519) }

        nonisolated(unsafe) static let extensionKeyShareServerHello: [Byte] = valid {
            try IETF.RFC.`8446`.Extension.KeyShare.ServerHello(serverShare: IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1)]))
        }

        nonisolated(unsafe) static let extensionOidFilters: [Byte] = valid {
            try IETF.RFC.`8446`.Extension.OidFilters(filters: [IETF.RFC.`8446`.Extension.OidFilters.Filter(certificateExtensionOID: [Byte(1)], certificateExtensionValues: [Byte(1)])])
        }

        nonisolated(unsafe) static let extensionPadding: [Byte] = valid { try IETF.RFC.`8446`.Extension.Padding(padding: [Byte(0)]) }

        nonisolated(unsafe) static let extensionPostHandshakeAuth: [Byte] = valid { try IETF.RFC.`8446`.Extension.PostHandshakeAuth() }

        nonisolated(unsafe) static let extensionPreSharedKeyOfferedPsks: [Byte] = valid {
            try IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks(
                identities: [IETF.RFC.`8446`.Extension.PreSharedKey.Identity(identity: [Byte(1)], obfuscatedTicketAge: 1)],
                binders: [[Byte](repeating: Byte(1), count: 32)]
            )
        }

        nonisolated(unsafe) static let extensionPreSharedKeyServerHello: [Byte] = valid { try IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello(selectedIdentity: 1) }

        nonisolated(unsafe) static let extensionPskKeyExchangeModes: [Byte] = valid { try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(keModes: [.pskDheKe]) }

        nonisolated(unsafe) static let extensionSignatureAlgorithms: [Byte] = valid { try IETF.RFC.`8446`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]) }

        nonisolated(unsafe) static let extensionSignatureAlgorithmsCert: [Byte] = valid { try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(supportedSignatureAlgorithms: [.ecdsaSecp256r1Sha256]) }

        nonisolated(unsafe) static let extensionSupportedGroups: [Byte] = valid { try IETF.RFC.`8446`.Extension.SupportedGroups(namedGroupList: [.x25519]) }

        nonisolated(unsafe) static let extensionSupportedVersionsClientHello: [Byte] = valid { try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(versions: [.tls1_3]) }

        nonisolated(unsafe) static let extensionSupportedVersionsServerHello: [Byte] = valid { try IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3) }

        nonisolated(unsafe) static let handshakeCertificate: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.Certificate(certificateList: [IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1)])])
        }

        nonisolated(unsafe) static let handshakeCertificateRequest: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.CertificateRequest(extensions: [IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 13), data: [Byte(1)])])
        }

        nonisolated(unsafe) static let handshakeCertificateVerify: [Byte] = valid { try IETF.RFC.`8446`.Handshake.CertificateVerify(algorithm: .ecdsaSecp256r1Sha256, signature: [Byte(1)]) }

        nonisolated(unsafe) static let handshakeClientHello: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.ClientHello(
                random: [Byte](repeating: Byte(1), count: 32),
                cipherSuites: [.aes128GcmSha256],
                extensions: [IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 43), data: [Byte(2), Byte(3), Byte(4)])]
            )
        }

        nonisolated(unsafe) static let handshakeEncryptedExtensions: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.EncryptedExtensions(extensions: [IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])])
        }

        nonisolated(unsafe) static let handshakeEndOfEarlyData: [Byte] = valid { try IETF.RFC.`8446`.Handshake.EndOfEarlyData() }

        nonisolated(unsafe) static let handshakeMessage: [Byte] = valid { try IETF.RFC.`8446`.Handshake.Message(type: .clientHello, body: [Byte(1)]) }

        nonisolated(unsafe) static let handshakeNewSessionTicket: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.NewSessionTicket(ticketLifetime: 1, ticketAgeAdd: 1, ticketNonce: [Byte(1)], ticket: [Byte(1)])
        }

        nonisolated(unsafe) static let handshakeServerHello: [Byte] = valid {
            try IETF.RFC.`8446`.Handshake.ServerHello(
                random: [Byte](repeating: Byte(1), count: 32),
                cipherSuite: .aes128GcmSha256,
                extensions: [IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 43), data: [Byte(3), Byte(4)])]
            )
        }

        nonisolated(unsafe) static let keyScheduleHkdfLabel: [Byte] = valid { try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: "derived", context: []) }

        nonisolated(unsafe) static let recordBytes: [Byte] = valid { try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: [Byte(1)]) }

        static func valid<Value: Binary.Serializable>(_ make: () throws -> Value) -> [Byte] {
            do { return try make().bytes } catch { return [] }
        }

        @Test
        func `parsing a valid Extension.CertificateAuthorities costs what it keeps`() {
            #expect(!Self.extensionCertificateAuthorities.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.CertificateAuthorities.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.CertificateAuthorities(binary: Self.extensionCertificateAuthorities)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.Cookie costs what it keeps`() {
            #expect(!Self.extensionCookie.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.Cookie.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.Cookie(binary: Self.extensionCookie)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.Data costs what it keeps`() {
            #expect(!Self.extensionData.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.Data.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.Data(binary: Self.extensionData)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.EarlyData.Indication costs what it keeps`() {
            Self.record("IETF.RFC.`8446`.Extension.EarlyData.Indication.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.EarlyData.Indication(binary: Self.extensionEarlyDataIndication)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.EarlyData.Ticket costs what it keeps`() {
            #expect(!Self.extensionEarlyDataTicket.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.EarlyData.Ticket.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.EarlyData.Ticket(binary: Self.extensionEarlyDataTicket)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.KeyShare.ClientHello costs what it keeps`() {
            #expect(!Self.extensionKeyShareClientHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ClientHello.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(binary: Self.extensionKeyShareClientHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.KeyShare.HelloRetryRequest costs what it keeps`() {
            #expect(!Self.extensionKeyShareHelloRetryRequest.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest(binary: Self.extensionKeyShareHelloRetryRequest)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.KeyShare.ServerHello costs what it keeps`() {
            #expect(!Self.extensionKeyShareServerHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ServerHello.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.KeyShare.ServerHello(binary: Self.extensionKeyShareServerHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.OidFilters costs what it keeps`() {
            #expect(!Self.extensionOidFilters.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.OidFilters.init(binary:)", expected: 3) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.OidFilters(binary: Self.extensionOidFilters)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.Padding costs what it keeps`() {
            #expect(!Self.extensionPadding.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.Padding.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.Padding(binary: Self.extensionPadding)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.PostHandshakeAuth costs what it keeps`() {
            Self.record("IETF.RFC.`8446`.Extension.PostHandshakeAuth.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.PostHandshakeAuth(binary: Self.extensionPostHandshakeAuth)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.PreSharedKey.OfferedPsks costs what it keeps`() {
            #expect(!Self.extensionPreSharedKeyOfferedPsks.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks.init(binary:)", expected: 4) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks(binary: Self.extensionPreSharedKeyOfferedPsks)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.PreSharedKey.ServerHello costs what it keeps`() {
            #expect(!Self.extensionPreSharedKeyServerHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello(binary: Self.extensionPreSharedKeyServerHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.PskKeyExchangeModes costs what it keeps`() {
            #expect(!Self.extensionPskKeyExchangeModes.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.PskKeyExchangeModes.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(binary: Self.extensionPskKeyExchangeModes)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.SignatureAlgorithms costs what it keeps`() {
            #expect(!Self.extensionSignatureAlgorithms.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithms.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.SignatureAlgorithms(binary: Self.extensionSignatureAlgorithms)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.SignatureAlgorithmsCert costs what it keeps`() {
            #expect(!Self.extensionSignatureAlgorithmsCert.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(binary: Self.extensionSignatureAlgorithmsCert)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.SupportedGroups costs what it keeps`() {
            #expect(!Self.extensionSupportedGroups.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.SupportedGroups.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.SupportedGroups(binary: Self.extensionSupportedGroups)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.SupportedVersions.ClientHello costs what it keeps`() {
            #expect(!Self.extensionSupportedVersionsClientHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(binary: Self.extensionSupportedVersionsClientHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Extension.SupportedVersions.ServerHello costs what it keeps`() {
            #expect(!Self.extensionSupportedVersionsServerHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(binary: Self.extensionSupportedVersionsServerHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.Certificate costs what it keeps`() {
            #expect(!Self.handshakeCertificate.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.Certificate.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.Certificate(binary: Self.handshakeCertificate)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.CertificateRequest costs what it keeps`() {
            #expect(!Self.handshakeCertificateRequest.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.CertificateRequest.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.CertificateRequest(binary: Self.handshakeCertificateRequest)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.CertificateVerify costs what it keeps`() {
            #expect(!Self.handshakeCertificateVerify.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.CertificateVerify.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.CertificateVerify(binary: Self.handshakeCertificateVerify)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.ClientHello costs what it keeps`() {
            #expect(!Self.handshakeClientHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.ClientHello.init(binary:)", expected: 5) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.ClientHello(binary: Self.handshakeClientHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.EncryptedExtensions costs what it keeps`() {
            #expect(!Self.handshakeEncryptedExtensions.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.EncryptedExtensions.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.EncryptedExtensions(binary: Self.handshakeEncryptedExtensions)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.EndOfEarlyData costs what it keeps`() {
            Self.record("IETF.RFC.`8446`.Handshake.EndOfEarlyData.init(binary:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.EndOfEarlyData(binary: Self.handshakeEndOfEarlyData)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.Message costs what it keeps`() {
            #expect(!Self.handshakeMessage.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.Message.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.Message(binary: Self.handshakeMessage)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.NewSessionTicket costs what it keeps`() {
            #expect(!Self.handshakeNewSessionTicket.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.NewSessionTicket.init(binary:)", expected: 2) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.NewSessionTicket(binary: Self.handshakeNewSessionTicket)) } catch {}
            }
        }

        @Test
        func `parsing a valid Handshake.ServerHello costs what it keeps`() {
            #expect(!Self.handshakeServerHello.isEmpty)
            Self.record("IETF.RFC.`8446`.Handshake.ServerHello.init(binary:)", expected: 3) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Handshake.ServerHello(binary: Self.handshakeServerHello)) } catch {}
            }
        }

        @Test
        func `parsing a valid KeySchedule.HkdfLabel costs what it keeps`() {
            #expect(!Self.keyScheduleHkdfLabel.isEmpty)
            Self.record("IETF.RFC.`8446`.KeySchedule.HkdfLabel.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.KeySchedule.HkdfLabel(binary: Self.keyScheduleHkdfLabel)) } catch {}
            }
        }

        @Test
        func `parsing a valid Record costs what it keeps`() {
            #expect(!Self.recordBytes.isEmpty)
            Self.record("IETF.RFC.`8446`.Record.init(binary:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Record(binary: Self.recordBytes)) } catch {}
            }
        }
    }
#endif
