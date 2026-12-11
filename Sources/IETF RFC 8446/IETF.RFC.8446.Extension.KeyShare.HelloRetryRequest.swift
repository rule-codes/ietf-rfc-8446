public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    @frozen public struct HelloRetryRequest: Sendable, Hashable {

        public let selectedGroup: IETF.RFC.`8446`.Extension.NamedGroup

        public init(selectedGroup: IETF.RFC.`8446`.Extension.NamedGroup) {
            self.selectedGroup = selectedGroup
        }
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        value.selectedGroup.serialize(into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.KeyShare.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let group = try reader.uint16()
            try reader.expectEnd()
            self.init(selectedGroup: IETF.RFC.`8446`.Extension.NamedGroup(rawValue: group))
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.KeyShare.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
