public import Binary

extension IETF.RFC.`8446`.Extension.KeyShare {

    @frozen public struct Entry: Hashable {

        public let group: IETF.RFC.`8446`.Extension.NamedGroup

        public let keyExchange: [Byte]

        public init(
            group: IETF.RFC.`8446`.Extension.NamedGroup,
            keyExchange: [Byte]
        ) throws(IETF.RFC.`8446`.Extension.KeyShare.Error) {
            guard (1...0xFFFB).contains(keyExchange.count) else {
                throw .invalidKeyExchangeLength(keyExchange.count)
            }
            self.group = group
            self.keyExchange = keyExchange
        }

        init(__unchecked: Void, group: IETF.RFC.`8446`.Extension.NamedGroup, keyExchange: [Byte]) {
            self.group = group
            self.keyExchange = keyExchange
        }
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.Entry: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ entry: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        entry.group.serialize(into: &buffer)
        IETF.RFC.`8446`.Wire.appendVector16(entry.keyExchange, into: &buffer)
    }
}

extension IETF.RFC.`8446`.Extension.KeyShare.Entry {
    var encodedLength: Int { 4 + keyExchange.count }

    init(reading reader: inout IETF.RFC.`8446`.Wire.Reader) throws(IETF.RFC.`8446`.Wire.Error) {
        let group = try reader.uint16()
        let keyExchange = try reader.vector16()
        self.init(
            __unchecked: (),
            group: IETF.RFC.`8446`.Extension.NamedGroup(rawValue: group),
            keyExchange: keyExchange
        )
    }
}
