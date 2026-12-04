public import Binary

extension IETF.RFC.`8446`.Handshake {

    /// A value that is the body of one handshake message: its encoding fits the 24-bit length of
    /// `Handshake.Message`, because each payload type bounds its fields when it is made.
    protocol Payload: Binary.Serializable {
        static var handshakeType: IETF.RFC.`8446`.Handshake.MessageType { get }
    }
}
