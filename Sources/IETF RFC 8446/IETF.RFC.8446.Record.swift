public import Binary

extension IETF.RFC.`8446` {

    @frozen public struct Record: Hashable {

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

        IETF.RFC.`8446`.Wire.appendVector16(record.fragment, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        let wire = Array(bytes)
        guard wire.count >= 5 else {
            throw Error.truncated(wire.count)
        }
        let length = (UInt16(wire[3].underlying) << 8) | UInt16(wire[4].underlying)
        guard length <= Limits.maxCiphertextLength else {
            throw Error.fragmentTooLarge(Int(length))
        }
        guard let fragment = IETF.RFC.`8446`.Wire.slice(wire, from: Limits.headerSize, count: Int(length)) else {
            throw Error.truncated(wire.count)
        }
        self.contentType = IETF.RFC.`8446`.ContentType(rawValue: wire[0].underlying)
        self.legacyVersion = IETF.RFC.`8446`.ProtocolVersion(major: wire[1].underlying, minor: wire[2].underlying)
        self.fragment = Array(fragment)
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
