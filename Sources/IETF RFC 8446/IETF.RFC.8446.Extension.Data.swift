public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct Data: Hashable {

        public let type: IETF.RFC.`8446`.ExtensionType

        public let data: [Byte]

        public init(type: IETF.RFC.`8446`.ExtensionType, data: [Byte]) throws(Error) {
            guard data.count <= 0xFFFF else {
                throw Error.dataTooLong(data.count)
            }
            self.type = type
            self.data = data
        }

        init(__unchecked: Void, type: IETF.RFC.`8446`.ExtensionType, data: [Byte]) {
            self.type = type
            self.data = data
        }
    }
}

extension IETF.RFC.`8446`.Extension.Data {
    var encodedLength: Int { 4 + data.count }

    init<Payload: IETF.RFC.`8446`.Extension.Payload>(_ payload: Payload) {
        self.init(__unchecked: (), type: Payload.extensionType, data: payload.bytes)
    }

    init(reading reader: inout IETF.RFC.`8446`.Wire.Reader) throws(IETF.RFC.`8446`.Wire.Error) {
        let type = try reader.uint16()
        let data = try reader.vector16()
        self.init(__unchecked: (), type: IETF.RFC.`8446`.ExtensionType(rawValue: type), data: data)
    }
}

extension IETF.RFC.`8446`.Extension.Data: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ ext: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {

        ext.type.serialize(into: &buffer)

        let length = UInt16(ext.data.count)
        length.bytes(into: &buffer, endianness: .big)

        buffer.append(contentsOf: ext.data)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let type: UInt16
        let data: [Byte]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            type = try reader.uint16()
            data = try reader.vector16()
        } catch {
            throw .truncated
        }
        guard reader.isAtEnd else { throw .trailingData(reader.remaining) }

        self.init(
            __unchecked: (),
            type: IETF.RFC.`8446`.ExtensionType(rawValue: type),
            data: data
        )
    }
}
