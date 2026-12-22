public import Binary
public import struct Cardinal.Cardinal

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct Reader {

        @usableFromInline var buffer: [Byte]

        @usableFromInline var start: Int

        public let maximumBodyLength: Cardinal

        public init(maximumBodyLength: Cardinal = Cardinal(0xFF_FFFF as UInt)) {
            self.buffer = []
            self.start = 0
            self.maximumBodyLength = min(maximumBodyLength, Cardinal(0xFF_FFFF as UInt))
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Reader {

    public var pending: Int { buffer.count - start }

    public mutating func append<Bytes: Swift::Sequence>(_ fragment: Bytes)
    where Bytes.Element == Byte {
        if start > 0, start == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            start = 0
        }
        buffer.append(contentsOf: fragment)
    }

    public mutating func next() throws(IETF.RFC.`8446`.Handshake.Message.Error)
        -> IETF.RFC.`8446`.Handshake.Message?
    {
        guard pending >= 4 else { return nil }
        let rawType = buffer[start].underlying
        let length =
            (Int(buffer[start + 1].underlying) << 16)
            | (Int(buffer[start + 2].underlying) << 8)
            | Int(buffer[start + 3].underlying)
        guard Cardinal(UInt(length)) <= maximumBodyLength else {
            throw .bodyTooLong(length)
        }
        guard pending >= 4 + length else { return nil }
        let body = Array(buffer[start + 4..<start + 4 + length])
        start += 4 + length
        if start == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            start = 0
        }
        return try IETF.RFC.`8446`.Handshake.Message(
            type: IETF.RFC.`8446`.Handshake.MessageType(rawValue: rawType),
            body: body
        )
    }
}

extension IETF.RFC.`8446`.Handshake.Reader: Swift.Equatable {}
extension IETF.RFC.`8446`.Handshake.Reader: Swift.Hashable {}
