#if Byte
    import IETF_RFC_8446
    import IETF_RFC_8446_Standard_Library_Integration
    import Testing

    enum `IETF.RFC.8446.Record Tests` {}

    extension `IETF.RFC.8446.Record Tests` {
        @Suite struct Integration {
            @Test
            func `forwarder agrees with primary byte-domain construction`() throws {
                let uint8Fragment: [UInt8] = [1, 2, 3, 4]
                let record = try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: uint8Fragment)

                #expect(record.contentType == .handshake)
                #expect(record.legacyVersion == .legacy)
                #expect(record.fragment.count == 4)

                let byteFragment: [Byte] = uint8Fragment.map(Byte.init(bitPattern:))
                let primaryRecord = try IETF.RFC.`8446`.Record(contentType: .handshake, fragment: byteFragment)
                #expect(record == primaryRecord)
            }

            @Test
            func `forwarder rejects oversized fragment`() {
                let largeFragment = Array(repeating: UInt8(0), count: 16385)

                #expect(throws: IETF.RFC.`8446`.Record.Error.self) {
                    try IETF.RFC.`8446`.Record(contentType: .applicationData, fragment: largeFragment)
                }
            }
        }
    }
#endif
