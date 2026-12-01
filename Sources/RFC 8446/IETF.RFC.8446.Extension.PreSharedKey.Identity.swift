public import Binary

extension IETF.RFC.`8446`.Extension.PreSharedKey {

    public struct Identity: Sendable, Hashable {

        public let identity: [Byte]

        public let obfuscatedTicketAge: UInt32

        public init(
            identity: [Byte],
            obfuscatedTicketAge: UInt32
        ) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) {
            guard (1...0xFFFF).contains(identity.count) else {
                throw .invalidIdentityLength(identity.count)
            }
            self.identity = identity
            self.obfuscatedTicketAge = obfuscatedTicketAge
        }

        init(__unchecked: Void, identity: [Byte], obfuscatedTicketAge: UInt32) {
            self.identity = identity
            self.obfuscatedTicketAge = obfuscatedTicketAge
        }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.Identity: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ identity: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector16(identity.identity, into: &buffer)
        buffer.append(contentsOf: identity.obfuscatedTicketAge.bytes(endianness: .big))
    }
}

extension IETF.RFC.`8446`.Wire.Reader {

    mutating func pskIdentity() throws(IETF.RFC.`8446`.Wire.Error)
        -> IETF.RFC.`8446`.Extension.PreSharedKey.Identity
    {
        let identity = try vector16()
        let age = try uint32()
        return IETF.RFC.`8446`.Extension.PreSharedKey.Identity(
            __unchecked: (),
            identity: identity,
            obfuscatedTicketAge: age
        )
    }
}
