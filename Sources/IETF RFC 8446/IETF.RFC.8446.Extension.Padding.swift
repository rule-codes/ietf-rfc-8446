public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct Padding: Sendable, Hashable {

        public let padding: [Byte]

        public init(padding: [Byte]) throws(Error) {
            try Self.validate(padding)
            self.padding = padding
        }

        public init(length: Cardinal) throws(Error) {
            let count = Int(clamping: length)
            guard count <= 0xFFFF else {
                throw Error.invalidPaddingLength(count)
            }
            self.padding = Array(repeating: Byte(0), count: count)
        }
    }
}

extension IETF.RFC.`8446`.Extension.Padding {
    private static func validate(_ padding: [Byte]) throws(Error) {
        guard padding.count <= 0xFFFF else {
            throw Error.invalidPaddingLength(padding.count)
        }
        if let offset = padding.firstIndex(where: { $0 != Byte(0) }) {
            throw Error.nonZeroByte(offset)
        }
    }
}

extension IETF.RFC.`8446`.Extension.Padding {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .padding
}

extension IETF.RFC.`8446`.Extension.Padding: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: value.padding)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        let padding = Array(bytes)
        try Self.validate(padding)
        self.padding = padding
    }
}

extension IETF.RFC.`8446`.Extension.Padding: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
