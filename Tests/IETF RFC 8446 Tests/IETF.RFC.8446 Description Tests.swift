import IETF_RFC_8446
import Testing

@Suite struct `IETF.RFC.8446 Description Tests` {
    @Test(arguments: [
        (0, "close_notify"),
        (10, "unexpected_message"),
        (20, "bad_record_mac"),
        (22, "record_overflow"),
        (40, "handshake_failure"),
        (42, "bad_certificate"),
        (43, "unsupported_certificate"),
        (44, "certificate_revoked"),
        (45, "certificate_expired"),
        (46, "certificate_unknown"),
        (47, "illegal_parameter"),
        (48, "unknown_ca"),
        (49, "access_denied"),
        (50, "decode_error"),
        (51, "decrypt_error"),
        (70, "protocol_version"),
        (71, "insufficient_security"),
        (80, "internal_error"),
        (86, "inappropriate_fallback"),
        (90, "user_canceled"),
        (109, "missing_extension"),
        (110, "unsupported_extension"),
        (112, "unrecognized_name"),
        (113, "bad_certificate_status_response"),
        (115, "unknown_psk_identity"),
        (116, "certificate_required"),
        (120, "no_application_protocol"),
        (200, "alert(200)"),
    ])
    func `an alert is described by its name in section 6`(rawValue: UInt8, name: String) {
        #expect(IETF.RFC.`8446`.Alert.Description(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (0x1301, "TLS_AES_128_GCM_SHA256"),
        (0x1302, "TLS_AES_256_GCM_SHA384"),
        (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
        (0x1304, "TLS_AES_128_CCM_SHA256"),
        (0x1305, "TLS_AES_128_CCM_8_SHA256"),
        (0x002F, "CipherSuite(0x002f)"),
    ])
    func `a cipher suite is described by its name in appendix B.4`(rawValue: UInt16, name: String) {
        #expect(IETF.RFC.`8446`.CipherSuite(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (0, "server_name"),
        (1, "max_fragment_length"),
        (5, "status_request"),
        (10, "supported_groups"),
        (13, "signature_algorithms"),
        (14, "use_srtp"),
        (15, "heartbeat"),
        (16, "application_layer_protocol_negotiation"),
        (18, "signed_certificate_timestamp"),
        (19, "client_certificate_type"),
        (20, "server_certificate_type"),
        (21, "padding"),
        (41, "pre_shared_key"),
        (42, "early_data"),
        (43, "supported_versions"),
        (44, "cookie"),
        (45, "psk_key_exchange_modes"),
        (47, "certificate_authorities"),
        (48, "oid_filters"),
        (49, "post_handshake_auth"),
        (50, "signature_algorithms_cert"),
        (51, "key_share"),
        (9999, "extension(9999)"),
    ])
    func `an extension type is described by its name in section 4.2`(rawValue: UInt16, name: String) {
        #expect(IETF.RFC.`8446`.ExtensionType(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (0, "psk_ke"),
        (1, "psk_dhe_ke"),
        (9, "psk_key_exchange_mode(9)"),
    ])
    func `a PSK key exchange mode is described by its name in section 4.2.9`(rawValue: UInt8, name: String) {
        #expect(IETF.RFC.`8446`.Extension.PskKeyExchangeMode(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (0, "update_not_requested"),
        (1, "update_requested"),
        (9, "key_update_request(9)"),
    ])
    func `a key update request is described by its name in section 4.6.3`(rawValue: UInt8, name: String) {
        #expect(IETF.RFC.`8446`.Handshake.KeyUpdate.Request(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (1, "client_hello"),
        (2, "server_hello"),
        (4, "new_session_ticket"),
        (5, "end_of_early_data"),
        (8, "encrypted_extensions"),
        (11, "certificate"),
        (13, "certificate_request"),
        (15, "certificate_verify"),
        (20, "finished"),
        (24, "key_update"),
        (254, "message_hash"),
        (99, "handshake(99)"),
    ])
    func `a handshake message type is described by its name in section 4`(rawValue: UInt8, name: String) {
        #expect(IETF.RFC.`8446`.Handshake.MessageType(rawValue: rawValue).description == name)
    }

    @Test(arguments: [
        (0x0300, "SSL 3.0"),
        (0x0301, "TLS 1.0"),
        (0x0302, "TLS 1.1"),
        (0x0303, "TLS 1.2"),
        (0x0304, "TLS 1.3"),
        (0x0507, "TLS 5.7"),
    ])
    func `a protocol version is described by its number`(rawValue: UInt16, name: String) {
        #expect(IETF.RFC.`8446`.ProtocolVersion(rawValue: rawValue).description == name)
    }

    @Test func `a warning alert has the level warning`() {
        let alert = IETF.RFC.`8446`.Alert.warning(.userCanceled)
        #expect(alert.level == .warning)
        #expect(alert.alertDescription == .userCanceled)
    }

    @Test func `a parse error says what was wrong and by how much`() {
        #expect(IETF.RFC.`8446`.Extension.EarlyData.Error.truncated.description == "TLS early_data truncated")
        #expect(IETF.RFC.`8446`.Extension.EarlyData.Error.trailingData(3).description == "TLS early_data has 3 trailing bytes")
        #expect(
            IETF.RFC.`8446`.Extension.PostHandshakeAuth.Error.trailingData(3).description
                == "TLS post_handshake_auth has 3 trailing bytes (body must be empty)"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.EndOfEarlyData.Error.trailingData(3).description
                == "TLS EndOfEarlyData has 3 trailing bytes (body must be empty)"
        )
        #expect(IETF.RFC.`8446`.Handshake.KeyUpdate.Error.truncated.description == "TLS KeyUpdate truncated")
        #expect(IETF.RFC.`8446`.Handshake.KeyUpdate.Error.trailingData(3).description == "TLS KeyUpdate has 3 trailing bytes")
    }

    @Test(arguments: [
        (0, "invalid"),
        (20, "change_cipher_spec"),
        (21, "alert"),
        (22, "handshake"),
        (23, "application_data"),
        (24, "heartbeat"),
        (99, "content_type(99)"),
    ])
    func `a content type is described by its name in section 5.1`(rawValue: UInt8, name: String) {
        #expect(IETF.RFC.`8446`.ContentType(rawValue: rawValue).description == name)
    }

    @Test(
        arguments: [
            (0x1301, "AES-128-GCM", "SHA-256", 16),
            (0x1302, "AES-256-GCM", "SHA-384", 32),
            (0x1303, "ChaCha20-Poly1305", "SHA-256", 32),
            (0x1304, "AES-128-CCM", "SHA-256", 16),
            (0x1305, "AES-128-CCM-8", "SHA-256", 16),
            (0x002F, nil, nil, nil),
        ] as [(UInt16, String?, String?, Int?)]
    )
    func `a cipher suite of TLS 1.3 names its algorithms and key length`(rawValue: UInt16, aead: String?, hash: String?, keyLength: Int?) {
        let suite = IETF.RFC.`8446`.CipherSuite(rawValue: rawValue)
        #expect(suite.aeadAlgorithm == aead)
        #expect(suite.hashAlgorithm == hash)
        #expect(suite.keyLength == keyLength)
    }

    @Test func `a truncated structure is named`() {
        #expect(IETF.RFC.`8446`.Extension.CertificateAuthorities.Error.truncated.description == "TLS certificate_authorities truncated")
        #expect(IETF.RFC.`8446`.Extension.Cookie.Error.truncated.description == "TLS cookie truncated")
        #expect(IETF.RFC.`8446`.Extension.Data.Error.truncated.description == "TLS extension truncated")
        #expect(IETF.RFC.`8446`.Extension.KeyShare.Error.truncated.description == "TLS key_share truncated")
        #expect(IETF.RFC.`8446`.Extension.OidFilters.Error.truncated.description == "TLS oid_filters truncated")
        #expect(IETF.RFC.`8446`.Extension.PreSharedKey.Error.truncated.description == "TLS pre_shared_key truncated")
        #expect(IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error.truncated.description == "TLS psk_key_exchange_modes truncated")
        #expect(IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error.truncated.description == "TLS signature_algorithms truncated")
        #expect(IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.Error.truncated.description == "TLS signature_algorithms_cert truncated")
        #expect(IETF.RFC.`8446`.Extension.SupportedGroups.Error.truncated.description == "TLS supported_groups truncated")
        #expect(IETF.RFC.`8446`.Extension.SupportedVersions.Error.truncated.description == "TLS supported_versions truncated")
        #expect(IETF.RFC.`8446`.Handshake.Certificate.Error.truncated.description == "TLS Certificate truncated")
        #expect(IETF.RFC.`8446`.Handshake.CertificateRequest.Error.truncated.description == "TLS CertificateRequest truncated")
        #expect(IETF.RFC.`8446`.Handshake.CertificateVerify.Error.truncated.description == "TLS CertificateVerify truncated")
        #expect(IETF.RFC.`8446`.Handshake.ClientHello.Error.truncated.description == "TLS ClientHello truncated")
        #expect(IETF.RFC.`8446`.Handshake.EncryptedExtensions.Error.truncated.description == "TLS EncryptedExtensions truncated")
        #expect(IETF.RFC.`8446`.Handshake.Message.Error.truncated.description == "TLS handshake message truncated")
        #expect(IETF.RFC.`8446`.Handshake.NewSessionTicket.Error.truncated.description == "TLS NewSessionTicket truncated")
        #expect(IETF.RFC.`8446`.Handshake.ServerHello.Error.truncated.description == "TLS ServerHello truncated")
        #expect(IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.truncated.description == "TLS HkdfLabel truncated")
        #expect(IETF.RFC.`8446`.Record.Error.truncated(3).description == "TLS record truncated: 3 bytes")
    }

    @Test func `a structure with bytes after it is named with their number`() {
        #expect(IETF.RFC.`8446`.Extension.CertificateAuthorities.Error.trailingData(3).description == "TLS certificate_authorities has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.Cookie.Error.trailingData(3).description == "TLS cookie has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.Data.Error.trailingData(3).description == "TLS extension has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.KeyShare.Error.trailingData(3).description == "TLS key_share has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.OidFilters.Error.trailingData(3).description == "TLS oid_filters has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.PreSharedKey.Error.trailingData(3).description == "TLS pre_shared_key has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.PskKeyExchangeModes.Error.trailingData(3).description == "TLS psk_key_exchange_modes has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.SignatureAlgorithms.Error.trailingData(3).description == "TLS signature_algorithms has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert.Error.trailingData(3).description == "TLS signature_algorithms_cert has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.SupportedGroups.Error.trailingData(3).description == "TLS supported_groups has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Extension.SupportedVersions.Error.trailingData(3).description == "TLS supported_versions has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.Certificate.Error.trailingData(3).description == "TLS Certificate has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.CertificateRequest.Error.trailingData(3).description == "TLS CertificateRequest has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.CertificateVerify.Error.trailingData(3).description == "TLS CertificateVerify has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.ClientHello.Error.trailingData(3).description == "TLS ClientHello has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.EncryptedExtensions.Error.trailingData(3).description == "TLS EncryptedExtensions has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.NewSessionTicket.Error.trailingData(3).description == "TLS NewSessionTicket has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.Handshake.ServerHello.Error.trailingData(3).description == "TLS ServerHello has 3 trailing bytes")
        #expect(IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.trailingData(3).description == "TLS HkdfLabel has 3 trailing bytes")
    }

    @Test func `a length over its bound is named with the bound`() {
        #expect(
            IETF.RFC.`8446`.Handshake.Certificate.Error.entryExtensionsTooLong(65536).description
                == "TLS CertificateEntry extensions too long: 65536 bytes (max 65535)"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.Certificate.Error.certificateListTooLong(16_777_216).description
                == "TLS Certificate certificate_list too long: 16777216 bytes"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.CertificateRequest.Error.extensionsTooLong(65536).description
                == "TLS CertificateRequest extensions too long: 65536 bytes (max 65535)"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.NewSessionTicket.Error.extensionsTooLong(65535).description
                == "TLS NewSessionTicket extensions too long: 65535 bytes (max 65534)"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.ServerHello.Error.extensionsTooLong(65536).description
                == "TLS ServerHello extensions too long: 65536 bytes (max 65535)"
        )
        #expect(
            IETF.RFC.`8446`.Handshake.Message.Error.lengthMismatch(2, 1).description
                == "TLS handshake message length mismatch: declared 2, available 1"
        )
        #expect(
            IETF.RFC.`8446`.Record.InnerPlaintext.Error.contentTooLarge(16385).description
                == "TLSInnerPlaintext content too large: 16385 bytes (max 16384)"
        )
    }
}
