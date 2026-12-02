public import Binary

extension IETF.RFC.`8446`.Extension {

    public struct PostHandshakeAuth: Sendable, Hashable {

        public init() {}

        public var extensionData: IETF.RFC.`8446`.Extension.Data {
            IETF.RFC.`8446`.Extension.Data(__unchecked: (), type: Self.extensionType, data: [])
        }
    }
}

extension IETF.RFC.`8446`.Extension.PostHandshakeAuth {
    public static let extensionType: IETF.RFC.`8446`.Extension.ExtensionType = .postHandshakeAuth
}

extension IETF.RFC.`8446`.Extension.PostHandshakeAuth: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {}

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        guard bytes.isEmpty else { throw .trailingData(bytes.count) }
        self.init()
    }
}
