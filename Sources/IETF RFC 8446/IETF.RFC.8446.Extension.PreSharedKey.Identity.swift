public import Binary

extension IETF.RFC.`8446`.Extension.PreSharedKey {

    @frozen public struct Identity: Hashable {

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
        identity.obfuscatedTicketAge.bytes(into: &buffer, endianness: .big)
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.Identity {
    var encodedLength: Int { 2 + identity.count + 4 }

    init(reading reader: inout IETF.RFC.`8446`.Wire.Reader) throws(IETF.RFC.`8446`.Wire.Error) {
        let identity = try reader.vector16()
        let age = try reader.uint32()
        self.init(
            __unchecked: (),
            identity: identity,
            obfuscatedTicketAge: age
        )
    }
}
