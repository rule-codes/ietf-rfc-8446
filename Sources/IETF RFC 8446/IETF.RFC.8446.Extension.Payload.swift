public import Binary

extension IETF.RFC.`8446`.Extension {

    /// A value that is the body of one extension: its encoding fits the 16-bit length of `Extension.Data`, because
    /// each payload type bounds its fields when it is made.
    protocol Payload: Binary.Serializable {
        static var extensionType: IETF.RFC.`8446`.ExtensionType { get }
    }
}
