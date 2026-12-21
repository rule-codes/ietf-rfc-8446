public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct SupportedGroups: Sendable, Hashable {

        public let namedGroupList: [NamedGroup]

        public init(namedGroupList: [NamedGroup]) throws(Error) {
            guard (1...32766).contains(namedGroupList.count) else {
                throw Error.invalidGroupCount(namedGroupList.count)
            }
            self.namedGroupList = namedGroupList
        }

        init(__unchecked: Void, namedGroupList: [NamedGroup]) {
            self.namedGroupList = namedGroupList
        }
    }
}

extension IETF.RFC.`8446`.Extension.SupportedGroups {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .supportedGroups
}

extension IETF.RFC.`8446`.Extension.SupportedGroups: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendUInt16List(value.namedGroupList.map { $0.rawValue }, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let values = try reader.uint16List(IETF.RFC.`8446`.Extension.NamedGroup.init(rawValue:))
            try reader.expectEnd()
            self.init(__unchecked: (), namedGroupList: values)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self = try Self(namedGroupList: namedGroupList)
    }
}

extension IETF.RFC.`8446`.Extension.SupportedGroups: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
