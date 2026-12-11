public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct Certificate: Sendable, Hashable {

        public let certificateRequestContext: [Byte]

        public let certificateList: [Entry]

        public init(certificateRequestContext: [Byte] = [], certificateList: [Entry]) throws(Error) {
            guard certificateRequestContext.count <= 0xFF else {
                throw Error.invalidContextLength(certificateRequestContext.count)
            }
            let blockLength = certificateList.reduce(0) {
                $0 + 3 + $1.certificateData.count + 2
                    + IETF.RFC.`8446`.Wire.extensionsBlockLength($1.extensions)
            }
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

        var entriesBlock: [Byte] = []
        for entry in certificate.certificateList {
            Entry.serialize(entry, into: &entriesBlock)
        }
        IETF.RFC.`8446`.Wire.appendVector24(entriesBlock, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let context: [Byte]
        let entries: [Entry]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            context = try reader.vector8()
            let entriesBlock = try reader.vector24()
            var sub = IETF.RFC.`8446`.Wire.Reader(entriesBlock)
            entries = try sub.elements(minimumSize: 5) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Handshake.Certificate.Entry(reading: &cursor)
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(
            certificateRequestContext: context,
            certificateList: entries.map { entry throws(Error) in
                try Entry(certificateData: entry.certificateData, extensions: entry.extensions)
            }
        )
    }
}

extension IETF.RFC.`8446`.Handshake.Certificate: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
