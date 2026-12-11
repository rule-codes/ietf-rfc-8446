public import Binary

extension IETF.RFC.`8446`.Handshake {

    protocol Payload: Binary.Serializable {
        static var handshakeType: IETF.RFC.`8446`.Handshake.MessageType { get }
    }
}
