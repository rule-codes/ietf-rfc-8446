#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_8446
    import Testing

    extension Allocations {
        @Test
        func `a list of certificate authorities serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.CertificateAuthorities(authorities: [[Byte(1)]])
            Self.record("IETF.RFC.`8446`.Extension.CertificateAuthorities.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.CertificateAuthorities.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.CertificateAuthorities.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a client's list of key shares serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let entry = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1)])
            let value = try IETF.RFC.`8446`.Extension.KeyShare.ClientHello(clientShares: [entry])
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ClientHello.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.KeyShare.ClientHello.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ClientHello.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a server's key share serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let entry = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1)])
            let value = IETF.RFC.`8446`.Extension.KeyShare.ServerHello(serverShare: entry)
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ServerHello.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.KeyShare.ServerHello.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.ServerHello.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a list of OID filters serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.OidFilters(filters: [try .init(certificateExtensionOID: [Byte(1)], certificateExtensionValues: [Byte(1)])])
            Self.record("IETF.RFC.`8446`.Extension.OidFilters.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.OidFilters.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.OidFilters.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a list of signature algorithms serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.SignatureAlgorithms(supportedSignatureAlgorithms: [.init(rawValue: 0x0403)])
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithms.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.SignatureAlgorithms.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithms.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a list of certificate signature algorithms serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert(supportedSignatureAlgorithms: [.init(rawValue: 0x0403)])
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a list of groups serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.SupportedGroups(namedGroupList: [.x25519])
            Self.record("IETF.RFC.`8446`.Extension.SupportedGroups.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.SupportedGroups.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.SupportedGroups.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `padding serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.Padding(padding: [Byte(0)])
            Self.record("IETF.RFC.`8446`.Extension.Padding.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.Padding.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.Padding.extensionData", expected: 1) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `an offer of keys serializes into a buffer with room without allocating, and its data keeps only the array it grows`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks(identities: [try .init(identity: [Byte(1)], obfuscatedTicketAge: 1)], binders: [Array(repeating: Byte(1), count: 32)])
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks.extensionData", expected: 3) {
                Benchmark.consume(value.extensionData)
            }
        }

        @Test
        func `a cookie, the exchange modes and a client's versions keep one array for their data, and serialize into room without allocating`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let cookie = try IETF.RFC.`8446`.Extension.Cookie(cookie: [Byte(1)])
            let modes = try IETF.RFC.`8446`.Extension.PskKeyExchangeModes(keModes: [.init(rawValue: 1)])
            let versions = try IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello(versions: [.tls1_3])
            Self.record("IETF.RFC.`8446`.Extension.Cookie.extensionData", expected: 1) {
                Benchmark.consume(cookie.extensionData)
            }
            Self.record("IETF.RFC.`8446`.Extension.PskKeyExchangeModes.extensionData", expected: 1) {
                Benchmark.consume(modes.extensionData)
            }
            Self.record("IETF.RFC.`8446`.Extension.PskKeyExchangeModes.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.PskKeyExchangeModes.serialize(modes, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello.extensionData", expected: 1) {
                Benchmark.consume(versions.extensionData)
            }
        }

        @Test
        func `a part of a structure serializes into a buffer with room without allocating`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let entry = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: .x25519, keyExchange: [Byte(1)])
            let filter = try IETF.RFC.`8446`.Extension.OidFilters.Filter(certificateExtensionOID: [Byte(1)], certificateExtensionValues: [Byte(1)])
            let identity = try IETF.RFC.`8446`.Extension.PreSharedKey.Identity(identity: [Byte(1)], obfuscatedTicketAge: 1)
            let certificate = try IETF.RFC.`8446`.Handshake.Certificate.Entry(certificateData: [Byte(1)])
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: "derived", context: [])
            let inner = try IETF.RFC.`8446`.Record.InnerPlaintext(content: [Byte(1)], type: .handshake)
            let record = try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: [Byte(1)])
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.Entry.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.KeyShare.Entry.serialize(entry, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.OidFilters.Filter.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.OidFilters.Filter.serialize(filter, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.Identity.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Extension.PreSharedKey.Identity.serialize(identity, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.Certificate.Entry.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.Certificate.Entry.serialize(certificate, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.KeySchedule.HkdfLabel.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.KeySchedule.HkdfLabel.serialize(label, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Record.InnerPlaintext.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Record.InnerPlaintext.serialize(inner, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Record.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Record.serialize(record, into: &buffer)
                Benchmark.consume(buffer.count)
            }
        }

        @Test
        func `a certificate verification serializes into room without allocating, and its message keeps one array for its body`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let value = try IETF.RFC.`8446`.Handshake.CertificateVerify(algorithm: .init(rawValue: 0x0403), signature: [Byte(1)])
            Self.record("IETF.RFC.`8446`.Handshake.CertificateVerify.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.CertificateVerify.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.CertificateVerify.message", expected: 1) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a certificate serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.Certificate(certificateList: [try .init(certificateData: [Byte(1)], extensions: [data])])
            Self.record("IETF.RFC.`8446`.Handshake.Certificate.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.Certificate.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.Certificate.message", expected: 2) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a certificate request serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.CertificateRequest(extensions: [data])
            Self.record("IETF.RFC.`8446`.Handshake.CertificateRequest.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.CertificateRequest.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.CertificateRequest.message", expected: 2) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `the encrypted extensions serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.EncryptedExtensions(extensions: [data])
            Self.record("IETF.RFC.`8446`.Handshake.EncryptedExtensions.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.EncryptedExtensions.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.EncryptedExtensions.message", expected: 2) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a new session ticket serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.NewSessionTicket(ticketLifetime: 1, ticketAgeAdd: 1, ticketNonce: [Byte(1)], ticket: [Byte(1)], extensions: [data])
            Self.record("IETF.RFC.`8446`.Handshake.NewSessionTicket.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.NewSessionTicket.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.NewSessionTicket.message", expected: 2) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a client hello serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.ClientHello(random: Array(repeating: Byte(1), count: 32), cipherSuites: [.init(rawValue: 0x1301)], extensions: [data])
            Self.record("IETF.RFC.`8446`.Handshake.ClientHello.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.ClientHello.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.ClientHello.message", expected: 3) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a server hello serializes into room without allocating, and the body of its message grows from empty as its bytes arrive`() throws {
            var buffer: [Byte] = []
            buffer.reserveCapacity(128)
            let data = try IETF.RFC.`8446`.Extension.Data(type: .init(rawValue: 1), data: [Byte(1)])
            let value = try IETF.RFC.`8446`.Handshake.ServerHello(random: Array(repeating: Byte(1), count: 32), cipherSuite: .init(rawValue: 0x1301), extensions: [data])
            Self.record("IETF.RFC.`8446`.Handshake.ServerHello.serialize(_:into:)", expected: 0) {
                buffer.removeAll(keepingCapacity: true)
                IETF.RFC.`8446`.Handshake.ServerHello.serialize(value, into: &buffer)
                Benchmark.consume(buffer.count)
            }
            Self.record("IETF.RFC.`8446`.Handshake.ServerHello.message", expected: 3) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a finished message's body is the one array it keeps`() throws {
            let value = try IETF.RFC.`8446`.Handshake.Finished(verifyData: [Byte(1)])
            Self.record("IETF.RFC.`8446`.Handshake.Finished.message", expected: 1) {
                Benchmark.consume(value.message)
            }
        }

        @Test
        func `a server hello says what its random means without allocating`() throws {
            let value = try IETF.RFC.`8446`.Handshake.ServerHello(random: Array(repeating: Byte(1), count: 32), cipherSuite: .init(rawValue: 0x1301), extensions: [])
            Self.record("IETF.RFC.`8446`.Handshake.ServerHello.downgrade", expected: 0) {
                Benchmark.consume(value.downgrade)
            }
            Self.record("IETF.RFC.`8446`.Handshake.ServerHello.isHelloRetryRequest", expected: 0) {
                Benchmark.consume(value.isHelloRetryRequest)
            }
        }
    }
#endif
