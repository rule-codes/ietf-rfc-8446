public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    @frozen public struct ClientHello: Hashable {

        public let clientShares: [Entry]

        public init(clientShares: [Entry]) throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            let blockLength = IETF.RFC.`8446`.Wire.length(of: clientShares) { $0.encodedLength }
            guard blockLength <= 0xFFFD else {
                throw .clientSharesTooLong(blockLength)
            }
            self.clientShares = clientShares
        }
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.ClientHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendLength16(IETF.RFC.`8446`.Wire.length(of: value.clientShares) { $0.encodedLength }, into: &buffer)
        for entry in value.clientShares {
            IETF.RFC.`8446`.Extension.KeyShare.Entry.serialize(entry, into: &buffer)
        }
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.KeyShare.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let entries: [IETF.RFC.`8446`.Extension.KeyShare.Entry]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            var sub = try reader.block16()
            entries = try sub.elements(minimumSize: 4) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Extension.KeyShare.Entry(reading: &cursor)
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated: throw .truncated
            }
        }
        for entry in entries {
            _ = try IETF.RFC.`8446`.Extension.KeyShare.Entry(group: entry.group, keyExchange: entry.keyExchange)
        }
        try self.init(
            clientShares: entries
        )
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.ClientHello: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.KeyShare.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
