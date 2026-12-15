public import Binary

extension IETF.RFC.`8446`.Record {

    @frozen public struct InnerPlaintext: Sendable, Hashable {

        public let content: [Byte]

        public let type: IETF.RFC.`8446`.ContentType

        public let padding: Int

        public init(
            content: [Byte],
            type: IETF.RFC.`8446`.ContentType,
            padding: Int = 0
        ) throws(Error) {
            guard padding >= 0 else {
                throw Error.negativePadding(padding)
            }
            guard content.count <= IETF.RFC.`8446`.Record.Limits.maxPlaintextLength else {
                throw Error.contentTooLarge(content.count)
            }
            let length = content.count + 1 + padding
            guard length <= IETF.RFC.`8446`.Record.Limits.maxInnerPlaintextLength else {
                throw Error.tooLarge(length)
            }
            guard type != .invalid else {
                throw Error.missingContentType
            }
            self.content = content
            self.type = type
            self.padding = padding
        }

        init(
            __unchecked: Void,
            content: [Byte],
            type: IETF.RFC.`8446`.ContentType,
            padding: Int
        ) {
            self.content = content
            self.type = type
            self.padding = padding
        }
    }
}

extension IETF.RFC.`8446`.Record.InnerPlaintext: Binary.Serializable {

    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ inner: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: inner.content)
        buffer.append(inner.type.byte)
        buffer.append(contentsOf: repeatElement(Byte(0), count: inner.padding))
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        let bytes = Array(bytes)
        guard bytes.count <= IETF.RFC.`8446`.Record.Limits.maxInnerPlaintextLength else {
            throw Error.tooLarge(bytes.count)
        }
        var end = bytes.count
        while end > 0, bytes[end - 1].underlying == 0 {
            end -= 1
        }
        guard end > 0 else {
            throw Error.missingContentType
        }
        let type = IETF.RFC.`8446`.ContentType(rawValue: bytes[end - 1].underlying)
        let content = Array(bytes[0..<end - 1])
        if content.isEmpty, type == .handshake || type == .alert {
            throw Error.emptyContent(type)
        }
        self.init(__unchecked: (), content: content, type: type, padding: bytes.count - end)
    }
}
