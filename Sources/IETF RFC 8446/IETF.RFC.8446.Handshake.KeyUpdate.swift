public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct KeyUpdate: Sendable, Hashable {

        public let requestUpdate: Request

        public init(requestUpdate: Request) {
            self.requestUpdate = requestUpdate
        }
    }
}

extension IETF.RFC.`8446`.Handshake.KeyUpdate {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .keyUpdate
}

extension IETF.RFC.`8446`.Handshake.KeyUpdate: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ update: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(update.requestUpdate.byte)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let raw: UInt8
        do throws(IETF.RFC.`8446`.Wire.Error) {
            raw = try reader.byte()
        } catch {
            throw .truncated
        }
        guard reader.isAtEnd else { throw .trailingData(reader.remaining) }
        self.init(requestUpdate: Request(rawValue: raw))
    }
}

extension IETF.RFC.`8446`.Handshake.KeyUpdate: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
