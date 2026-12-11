public import Binary

extension IETF.RFC.`8446`.Extension {

    protocol Payload: Binary.Serializable {
        static var extensionType: IETF.RFC.`8446`.ExtensionType { get }
    }
}
