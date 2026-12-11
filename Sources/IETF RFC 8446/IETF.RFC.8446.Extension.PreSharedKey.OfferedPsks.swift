public import Binary

extension IETF.RFC.`8446`.Extension.PreSharedKey {

    @frozen public struct OfferedPsks: Sendable, Hashable {

        public let identities: [Identity]

        public let binders: [[Byte]]

        public init(
            identities: [Identity],
            binders: [[Byte]]
        ) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) {
            guard !identities.isEmpty else {
                throw .invalidIdentityCount(identities.count)
            }
            guard binders.count == identities.count else {
                throw .binderCountMismatch(identities: identities.count, binders: binders.count)
            }
            for binder in binders {
                guard (32...255).contains(binder.count) else {
                    throw .invalidBinderLength(binder.count)
                }
            }
            let identitiesBlock = identities.reduce(0) { $0 + 2 + $1.identity.count + 4 }
            let bindersBlock = binders.reduce(0) { $0 + 1 + $1.count }
            let total = 2 + identitiesBlock + 2 + bindersBlock
            guard total <= 0xFFFF else {
                throw .offeredPsksTooLong(total)
            }
            self.identities = identities
            self.binders = binders
        }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var identitiesBlock: [Byte] = []
        for identity in value.identities {
            IETF.RFC.`8446`.Extension.PreSharedKey.Identity.serialize(identity, into: &identitiesBlock)
        }
        IETF.RFC.`8446`.Wire.appendVector16(identitiesBlock, into: &buffer)

        var bindersBlock: [Byte] = []
        for binder in value.binders {
            IETF.RFC.`8446`.Wire.appendVector8(binder, into: &bindersBlock)
        }
        IETF.RFC.`8446`.Wire.appendVector16(bindersBlock, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let identities: [IETF.RFC.`8446`.Extension.PreSharedKey.Identity]
        let binders: [[Byte]]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let identitiesBlock = try reader.vector16()
            var identitiesReader = IETF.RFC.`8446`.Wire.Reader(identitiesBlock)
            identities = try identitiesReader.elements(minimumSize: 6) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Extension.PreSharedKey.Identity(reading: &cursor)
            }

            let bindersBlock = try reader.vector16()
            var bindersReader = IETF.RFC.`8446`.Wire.Reader(bindersBlock)
            binders = try bindersReader.elements(minimumSize: 1) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try cursor.vector8()
            }

            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(
            identities: identities.map { identity throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error) in
                try IETF.RFC.`8446`.Extension.PreSharedKey.Identity(
                    identity: identity.identity,
                    obfuscatedTicketAge: identity.obfuscatedTicketAge
                )
            },
            binders: binders
        )
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.PreSharedKey.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
