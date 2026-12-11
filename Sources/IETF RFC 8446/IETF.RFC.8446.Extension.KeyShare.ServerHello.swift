public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    @frozen public struct ServerHello: Sendable, Hashable {

        public let serverShare: Entry

        public init(serverShare: Entry) {
            self.serverShare = serverShare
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
        do throws(IETF.RFC.`8446`.Wire.Error) {
            entry = try IETF.RFC.`8446`.Extension.KeyShare.Entry(reading: &reader)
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

extension IETF.RFC.`8446`.Extension.KeyShare.ServerHello: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.KeyShare.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
