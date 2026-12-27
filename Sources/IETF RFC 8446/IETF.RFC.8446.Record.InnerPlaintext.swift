import Addition
public import Binary
public import struct Cardinal.Cardinal

extension IETF.RFC.`8446`.Record {

    @frozen public struct InnerPlaintext: Hashable {

        public let content: [Byte]

        public let type: IETF.RFC.`8446`.ContentType

        public let padding: Cardinal

        public init(
            content: [Byte],
            type: IETF.RFC.`8446`.ContentType,
            padding: Cardinal = .zero
        ) throws(Error) {
            guard content.count <= IETF.RFC.`8446`.Record.Limits.maxPlaintextLength else {
                throw Error.contentTooLarge(content.count)
            }
            let length = Addition.saturating(content.count + 1, Int(clamping: padding))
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
            padding: Cardinal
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
        buffer.append(contentsOf: repeatElement(Byte(0), count: Int(clamping: UInt(inner.padding))))
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        let bytes = Array(bytes)
        guard bytes.count <= IETF.RFC.`8446`.Record.Limits.maxInnerPlaintextLength else {
            throw Error.tooLarge(bytes.count)
        }
        let padding = bytes.reversed().prefix { $0 == Byte(0) }.count
        let end = bytes.count &- padding &- 1
        guard end >= 0, end < bytes.count else {
            throw Error.missingContentType
        }
        let type = IETF.RFC.`8446`.ContentType(rawValue: bytes[end].underlying)
        let content = Array(bytes[0..<end])
        if content.isEmpty, type == .handshake || type == .alert {
            throw Error.emptyContent(type)
        }
        self.init(__unchecked: (), content: content, type: type, padding: Cardinal(UInt(padding)))
    }
}
