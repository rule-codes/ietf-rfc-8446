public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    public struct ServerHello: Sendable, Hashable {

        public let serverShare: Entry

        public init(serverShare: Entry) {
            self.serverShare = serverShare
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

extension IETF.RFC.`8446`.Extension.KeyShare.ServerHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Extension.KeyShare.Entry.serialize(value.serverShare, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.KeyShare.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let entry: IETF.RFC.`8446`.Extension.KeyShare.Entry
        do {
            entry = try reader.keyShareEntry()
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self.init(
            serverShare: try IETF.RFC.`8446`.Extension.KeyShare.Entry(
                group: entry.group,
                keyExchange: entry.keyExchange
            )
        )
    }
}
