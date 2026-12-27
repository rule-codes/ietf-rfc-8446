public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct Certificate: Hashable {

        public let certificateRequestContext: [Byte]

        public let certificateList: [Entry]

        public init(certificateRequestContext: [Byte] = [], certificateList: [Entry]) throws(Error) {
            guard certificateRequestContext.count <= 0xFF else {
                throw Error.invalidContextLength(certificateRequestContext.count)
            }
            let blockLength = IETF.RFC.`8446`.Wire.length(of: certificateList) { $0.encodedLength }
            guard blockLength <= 0xFF_FFFF - 4 - certificateRequestContext.count else {
                throw Error.certificateListTooLong(blockLength)
            }
            self.certificateRequestContext = certificateRequestContext
            self.certificateList = certificateList
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Certificate {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .certificate
}

extension IETF.RFC.`8446`.Handshake.Certificate: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ certificate: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector8(certificate.certificateRequestContext, into: &buffer)

        let length = IETF.RFC.`8446`.Wire.length(of: certificate.certificateList) { $0.encodedLength }
        IETF.RFC.`8446`.Wire.appendUInt24(UInt32(truncatingIfNeeded: length), into: &buffer)
        for entry in certificate.certificateList {
            Entry.serialize(entry, into: &buffer)
        }
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let context: [Byte]
        let entries: [Entry]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            context = try reader.vector8()
            var sub = try reader.block24()
            entries = try sub.elements(minimumSize: 5) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Handshake.Certificate.Entry(reading: &cursor)
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated: throw .truncated
            }
        }
        for entry in entries {
            _ = try Entry(certificateData: entry.certificateData, extensions: entry.extensions)
        }
        try self.init(
            certificateRequestContext: context,
            certificateList: entries
        )
    }
}

extension IETF.RFC.`8446`.Handshake.Certificate: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
