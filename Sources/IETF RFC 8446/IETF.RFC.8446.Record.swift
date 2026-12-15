public import Binary

extension IETF.RFC.`8446` {

    @frozen public struct Record: Sendable, Hashable {

        public let contentType: ContentType

        public let legacyVersion: ProtocolVersion

        public let fragment: [Byte]

        public init(
            contentType: ContentType,
            fragment: [Byte]
        ) throws(Error) {
            guard fragment.count <= Limits.maxPlaintextLength else {
                throw Error.fragmentTooLarge(fragment.count)
            }
            self.contentType = contentType
            self.legacyVersion = .legacy
            self.fragment = fragment
        }

        init(
            __unchecked: Void,
            contentType: ContentType,
            legacyVersion: ProtocolVersion,
            fragment: [Byte]
        ) {
            self.contentType = contentType
            self.legacyVersion = legacyVersion
            self.fragment = fragment
        }
    }
}

extension IETF.RFC.`8446`.Record: Binary.Serializable {

    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ record: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {

        buffer.append(record.contentType.byte)

        record.legacyVersion.serialize(into: &buffer)

        let length = UInt16(record.fragment.count)
        length.bytes(into: &buffer, endianness: .big)

        buffer.append(contentsOf: record.fragment)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        guard bytes.count >= Limits.headerSize else {
            throw Error.truncated(bytes.count)
        }

        let bytes = Array(bytes)
        func byte(_ offset: Int) -> UInt8 {
            bytes[offset].underlying
        }

        self.contentType = IETF.RFC.`8446`.ContentType(rawValue: byte(0))
        self.legacyVersion = IETF.RFC.`8446`.ProtocolVersion(rawValue: (UInt16(byte(1)) << 8) | UInt16(byte(2)))

        let length = (Int(byte(3)) << 8) | Int(byte(4))

        guard length <= Limits.maxCiphertextLength else {
            throw Error.fragmentTooLarge(length)
        }

        guard bytes.count >= Limits.headerSize + length else {
            throw Error.truncated(bytes.count)
        }

        self.fragment = Array(bytes[Limits.headerSize..<Limits.headerSize + length])
    }
}

extension IETF.RFC.`8446`.Record {

    public init(encryptedRecord: [Byte]) throws(Error) {
        guard encryptedRecord.count <= Limits.maxCiphertextLength else {
            throw Error.fragmentTooLarge(encryptedRecord.count)
        }
        self.init(
            __unchecked: (),
            contentType: .applicationData,
            legacyVersion: .legacy,
            fragment: encryptedRecord
        )
    }
}
