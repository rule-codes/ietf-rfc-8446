public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    public struct ClientHello: Sendable, Hashable {

        public let clientShares: [Entry]

        public init(clientShares: [Entry]) throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            let blockLength = clientShares.reduce(0) { $0 + 4 + $1.keyExchange.count }
            guard blockLength <= 0xFFFD else {
                throw .clientSharesTooLong(blockLength)
            }
            self.clientShares = clientShares
        }

        public var extensionData: IETF.RFC.`8446`.Extension.Data {
            IETF.RFC.`8446`.Extension.Data(
                __unchecked: (),
                type: IETF.RFC.`8446`.Extension.KeyShare.extensionType,
                data: self.bytes
            )
        }
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.ClientHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var block: [Byte] = []
        for entry in value.clientShares {
            IETF.RFC.`8446`.Extension.KeyShare.Entry.serialize(entry, into: &block)
        }
        IETF.RFC.`8446`.Wire.appendVector16(block, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.KeyShare.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        var entries: [IETF.RFC.`8446`.Extension.KeyShare.Entry] = []
        do {
            let block = try reader.vector16()
            var sub = IETF.RFC.`8446`.Wire.Reader(block)
            while !sub.isAtEnd {
                entries.append(try sub.keyShareEntry())
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(
            clientShares: entries.map { (entry) throws(IETF.RFC.`8446`.Extension.KeyShare.Error) in
                try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: entry.group, keyExchange: entry.keyExchange)
            }
        )
    }
}
