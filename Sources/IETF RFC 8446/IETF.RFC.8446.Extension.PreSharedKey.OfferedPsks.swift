import Addition
public import Binary

extension IETF.RFC.`8446`.Extension.PreSharedKey {

    @frozen public struct OfferedPsks: Hashable {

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
            let identitiesBlock = IETF.RFC.`8446`.Wire.length(of: identities) { $0.encodedLength }
            let bindersBlock = Self.bindersLength(binders)
            let total = Addition.saturating(Addition.saturating(4, identitiesBlock), bindersBlock)
            guard total <= 0xFFFF else {
                throw .offeredPsksTooLong(total)
            }
            self.identities = identities
            self.binders = binders
        }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks {
    static func bindersLength(_ binders: [[Byte]]) -> Int {
        IETF.RFC.`8446`.Wire.length(of: binders) { 1 + $0.count }
    }
}

extension IETF.RFC.`8446`.Extension.PreSharedKey.OfferedPsks: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendLength16(IETF.RFC.`8446`.Wire.length(of: value.identities) { $0.encodedLength }, into: &buffer)
        for identity in value.identities {
            IETF.RFC.`8446`.Extension.PreSharedKey.Identity.serialize(identity, into: &buffer)
        }

        IETF.RFC.`8446`.Wire.appendLength16(bindersLength(value.binders), into: &buffer)
        for binder in value.binders {
            IETF.RFC.`8446`.Wire.appendVector8(binder, into: &buffer)
        }
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.PreSharedKey.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let identities: [IETF.RFC.`8446`.Extension.PreSharedKey.Identity]
        let binders: [[Byte]]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            var identitiesReader = try reader.block16()
            identities = try identitiesReader.elements(minimumSize: 6) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Extension.PreSharedKey.Identity(reading: &cursor)
            }

            var bindersReader = try reader.block16()
            binders = try bindersReader.elements(minimumSize: 1) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try cursor.vector8()
            }

            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated: throw .truncated
            }
        }
        for identity in identities {
            _ = try IETF.RFC.`8446`.Extension.PreSharedKey.Identity(
                identity: identity.identity,
                obfuscatedTicketAge: identity.obfuscatedTicketAge
            )
        }
        try self.init(
            identities: identities,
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
