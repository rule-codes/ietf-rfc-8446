public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct Message: Sendable, Hashable {

        public let type: MessageType

        public let body: [Byte]

        public init(type: MessageType, body: [Byte]) throws(Error) {
            guard body.count <= 0xFF_FFFF else {
                throw Error.bodyTooLong(body.count)
            }
            self.type = type
            self.body = body
        }

        init(__unchecked: Void, type: MessageType, body: [Byte]) {
            self.type = type
            self.body = body
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Message {
    init<Payload: IETF.RFC.`8446`.Handshake.Payload>(_ payload: Payload) {
        self.init(__unchecked: (), type: Payload.handshakeType, body: payload.bytes)
    }
}

extension IETF.RFC.`8446`.Handshake.Message: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ message: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {

        buffer.append(message.type.byte)

        let length = message.body.count
        buffer.append(Byte(UInt8((length >> 16) & 0xFF)))
        buffer.append(Byte(UInt8((length >> 8) & 0xFF)))
        buffer.append(Byte(UInt8(length & 0xFF)))

        buffer.append(contentsOf: message.body)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let rawType: UInt8
        let length: Int
        do throws(IETF.RFC.`8446`.Wire.Error) {
            rawType = try reader.byte()
            length = try reader.uint24()
        } catch {
            throw .truncated
        }
        guard reader.remaining == length else {
            throw .lengthMismatch(length, reader.remaining)
        }
        let body: [Byte]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            body = try reader.take(length)
        } catch {
            throw .truncated
        }

        self.init(
            __unchecked: (),
            type: IETF.RFC.`8446`.Handshake.MessageType(rawValue: rawType),
            body: body
        )
    }
}
