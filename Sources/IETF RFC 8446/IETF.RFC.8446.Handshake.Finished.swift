public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct Finished: Sendable, Hashable {

        public let verifyData: [Byte]

        public init(verifyData: [Byte]) throws(Error) {
            guard verifyData.count <= 0xFF_FFFF else {
                throw Error.verifyDataTooLong(verifyData.count)
            }
            self.verifyData = verifyData
        }

        init(__unchecked: Void, verifyData: [Byte]) {
            self.verifyData = verifyData
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Finished {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .finished
}

extension IETF.RFC.`8446`.Handshake.Finished: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ finished: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: finished.verifyData)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        let verifyData = Array(bytes)
        guard verifyData.count <= 0xFF_FFFF else {
            throw Error.verifyDataTooLong(verifyData.count)
        }
        self.init(__unchecked: (), verifyData: verifyData)
    }
}

extension IETF.RFC.`8446`.Handshake.Finished: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
