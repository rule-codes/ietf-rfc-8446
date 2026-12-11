public import Binary

extension IETF.RFC.`8446`.Extension.PreSharedKey {

    @frozen public struct ServerHello: Sendable, Hashable {

        public let selectedIdentity: UInt16

        public init(selectedIdentity: UInt16) {
            self.selectedIdentity = selectedIdentity
        }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: value.selectedIdentity.bytes(endianness: .big))
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let index = try reader.uint16()
            try reader.expectEnd()
            self.init(selectedIdentity: index)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.PreSharedKey.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
