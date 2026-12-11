public import Binary

extension IETF.RFC.`8446`.KeySchedule {

    @frozen public struct Transcript: Sendable, Hashable {

        public private(set) var messages: [Byte]

        public init() {
            self.messages = []
        }

        public init(messages: [Byte]) {
            self.messages = messages
        }
    }
}

extension IETF.RFC.`8446`.KeySchedule.Transcript {
    public mutating func append(_ bytes: [Byte]) {
        messages.append(contentsOf: bytes)
    }

    public mutating func append(_ message: IETF.RFC.`8446`.Handshake.Message) {
        messages.append(contentsOf: message.bytes)
    }

    public func hash(using witness: IETF.RFC.`8446`.KeySchedule.Witness) -> [Byte] {
        witness.hash(messages)
    }
}
