public import Binary

extension IETF.RFC.`8446`.Extension.EarlyData {

    public struct Indication: Sendable, Hashable {

        public init() {}

        public var extensionData: IETF.RFC.`8446`.Extension.Data {
            IETF.RFC.`8446`.Extension.Data(
                __unchecked: (),
                type: IETF.RFC.`8446`.Extension.EarlyData.extensionType,
                data: []
            )
        }
    }
}

extension IETF.RFC.`8446`.Extension.EarlyData.Indication: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {

    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.EarlyData.Error)
    where Bytes.Element == Byte {
        guard bytes.isEmpty else { throw .trailingData(bytes.count) }
        self.init()
    }
}
