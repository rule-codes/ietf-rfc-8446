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

    public var pending: Int { buffer.count &- start }

    public mutating func append<Bytes: Swift::Sequence>(_ fragment: Bytes)
    where Bytes.Element == Byte {
        buffer.append(contentsOf: fragment)
    }

    @inline(__always)
    private func byte(_ offset: Int) -> UInt8? {
        let index = start &+ offset
        guard index >= 0, index < buffer.count else { return nil }
        return buffer[index].underlying
    }

    public mutating func next() throws(IETF.RFC.`8446`.Handshake.Message.Error)
        -> IETF.RFC.`8446`.Handshake.Message?
    {
        guard let type = byte(0), let high = byte(1), let middle = byte(2), let low = byte(3) else { return nil }
        let length = (UInt32(high) << 16) | (UInt32(middle) << 8) | UInt32(low)
        guard Cardinal(UInt(length)) <= maximumBodyLength else {
            throw .bodyTooLong(Int(length))
        }
        guard let fragment = IETF.RFC.`8446`.Wire.slice(buffer, from: start &+ 4, count: Int(length)) else { return nil }
        let body = Array(fragment)
        start = fragment.endIndex
        if start == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            start = 0
        }
        return try IETF.RFC.`8446`.Handshake.Message(
            type: IETF.RFC.`8446`.Handshake.MessageType(rawValue: type),
            body: body
        )
    }
}

extension IETF.RFC.`8446`.Handshake.Reader: Swift.Equatable {}
extension IETF.RFC.`8446`.Handshake.Reader: Swift.Hashable {}
